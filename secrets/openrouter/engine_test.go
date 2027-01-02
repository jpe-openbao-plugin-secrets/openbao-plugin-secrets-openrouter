// SPDX-License-Identifier: MPL-2.0

package openrouter

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
)

const goodKey, otherKey = "management-one", "management-two"

// fakeOpenRouter answers the key calls of the OpenRouter API and keeps its keys in memory.
type fakeOpenRouter struct {
	sync.Mutex
	keys       map[string]createRequest
	made       int
	answer     int // when set, the status of every call, with a body that holds a secret
	answerBody string
	delay      time.Duration
}

func (f *fakeOpenRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.Lock()
	delay := f.delay
	f.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	f.Lock()
	defer f.Unlock()
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	hash := strings.TrimPrefix(r.URL.Path, "/keys/")
	switch {
	case f.answer != 0:
		w.WriteHeader(f.answer)
		if f.answerBody != "" {
			_, _ = fmt.Fprint(w, f.answerBody)
		} else {
			_, _ = fmt.Fprint(w, `{"key":"leaked-management-key"}`)
		}
	case auth == "inference-key" && r.URL.Path == "/key":
		_, _ = fmt.Fprint(w, `{"data":{"is_management_key":false}}`)
	case auth != goodKey && auth != otherKey:
		w.WriteHeader(http.StatusUnauthorized)
	case r.URL.Path == "/key":
		_, _ = fmt.Fprint(w, `{"data":{"is_management_key":true}}`)
	case r.Method == http.MethodPost && r.URL.Path == "/keys":
		var in createRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.made++
		id := fmt.Sprintf("hash-%d", f.made)
		f.keys[id] = in
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"key":"api-key-%d","data":{"hash":%q}}`, f.made, id)
	case r.Method == http.MethodDelete && f.keys[hash].Name != "":
		delete(f.keys, hash)
		_, _ = fmt.Fprint(w, `{"deleted":true}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// newFake starts the stand-in with TLS and returns it with its address and its certificate.
func newFake(t *testing.T) (*fakeOpenRouter, string, string) {
	t.Helper()
	f := &fakeOpenRouter{keys: map[string]createRequest{}}
	server := httptest.NewTLSServer(f)
	t.Cleanup(server.Close)
	return f, server.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
}

func (f *fakeOpenRouter) issued() int {
	f.Lock()
	defer f.Unlock()
	return len(f.keys)
}

type testEngine struct {
	*testing.T
	*backend
	fake    *fakeOpenRouter
	storage logical.Storage
	address string
	caCert  string
}

func newTestEngine(t *testing.T, mountMax time.Duration) testEngine {
	t.Helper()
	fake, address, caCert := newFake(t)
	b := newBackend()
	if err := b.Setup(context.Background(), &logical.BackendConfig{
		System: &logical.StaticSystemView{DefaultLeaseTTLVal: time.Hour, MaxLeaseTTLVal: mountMax},
	}); err != nil {
		t.Fatal(err)
	}
	return testEngine{t, b, fake, &logical.InmemStorage{}, address, caCert}
}

// config returns a configuration that reaches the stand-in with key.
func (e testEngine) config(key string) map[string]any {
	return map[string]any{"address": e.address, "ca_cert": e.caCert, "management_key": key}
}

func (e testEngine) do(op logical.Operation, path string, data map[string]any) (*logical.Response, error) {
	resp, err := e.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: e.storage, Data: data})
	if err == nil && resp.IsError() {
		err = resp.Error()
	}
	return resp, err
}

func (e testEngine) must(op logical.Operation, path string, data map[string]any) *logical.Response {
	e.Helper()
	resp, err := e.do(op, path, data)
	if err != nil {
		e.Fatalf("%s %s: %v", op, path, err)
	}
	return resp
}

func (e testEngine) setup() {
	e.Helper()
	e.must(logical.UpdateOperation, "config", e.config(goodKey))
	e.must(logical.UpdateOperation, "roles/agent", map[string]any{"limit_usd": 0.5, "ttl": "24h"})
}

func TestConfigNeverShowsTheKey(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	if resp := e.must(logical.ReadOperation, "config", nil); resp != nil {
		t.Fatalf("empty config gives %v", resp.Data)
	}
	e.setup()
	data := e.must(logical.ReadOperation, "config", nil).Data
	if len(data) != 3 || data["address"] != e.address || data["ca_cert"] != e.caCert || data["fingerprint"] == "" ||
		strings.Contains(fmt.Sprint(data), goodKey) {
		t.Fatalf("config shows %v", data)
	}
}

func TestAddressDefaultsToOpenRouter(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	// A write without an address.
	written := &framework.FieldData{Raw: map[string]any{}, Schema: e.pathConfig().Fields}
	if got := written.Get("address"); got != defaultAddress {
		t.Fatalf("a write without an address takes %v", got)
	}
	// A configuration stored before the field existed.
	if err := e.storage.Put(context.Background(), &logical.StorageEntry{Key: configPath, Value: []byte(`{"management_key":"k"}`)}); err != nil {
		t.Fatal(err)
	}
	if c, err := getConfig(context.Background(), e.storage); err != nil || c.Address != defaultAddress || c.ManagementKey != "k" {
		t.Fatalf("the stored configuration has the address %q, %v", c.Address, err)
	}
}

func TestConfigKeepsTheOldKeyUnlessTheNewOneWorks(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	e.setup()
	// Each error names its own guard: another guard that refuses the same input does not pass for it.
	refused := map[string]map[string]any{
		"management_key is required": e.config(""),
		"status 401":                 e.config("unknown"),
		"not a management key":       e.config("inference-key"),
		// ca_cert is left out: a write replaces every field, so the stored certificate does not count.
		"failed to verify certificate":                   {"address": e.address, "management_key": otherKey},
		"PEM certificates and nothing else: text":        {"address": e.address, "ca_cert": "no certificate", "management_key": otherKey},
		"PEM certificates and nothing else: text before": {"address": e.address, "ca_cert": "text before\n" + e.caCert, "management_key": otherKey},
		"PEM certificates and nothing else: key": {
			"address": e.address, "ca_cert": e.caCert + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("no key")})), "management_key": otherKey,
		},
	}
	for _, address := range []string{
		"http" + strings.TrimPrefix(e.address, "https"), "https://", e.address + "?q=1", e.address + "?", e.address + "#f", e.address + "#", e.address + "/a/../b", e.address + "/%2e%2e/x",
		strings.Replace(e.address, "https://", "https://user:password@", 1),
	} {
		refused["https:// URL without user, query, fragment, percent sign or dot segment: "+address] = map[string]any{"address": address, "ca_cert": e.caCert, "management_key": otherKey}
	}
	for want, bad := range refused {
		want, _, _ = strings.Cut(want, ": ")
		if _, err := e.do(logical.UpdateOperation, "config", bad); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: want %q, error is %v", bad["address"], want, err)
		}
		if c, err := getConfig(context.Background(), e.storage); err != nil || c.ManagementKey != goodKey {
			t.Fatalf("%v: the stored management key changed, or: %v", bad["address"], err)
		}
	}
	good := e.config(otherKey)
	good["address"] = e.address + "/"
	e.must(logical.UpdateOperation, "config", good)
	if got := e.must(logical.ReadOperation, "config", nil).Data["address"]; got != e.address {
		t.Fatalf("the address is stored as %v", got)
	}
	if c, _ := getConfig(context.Background(), e.storage); c.ManagementKey != otherKey {
		t.Fatal("the new key was not stored")
	}
}

func TestRoles(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	for name, data := range map[string]map[string]any{
		"no limit":        {},
		"limit too small": {"limit_usd": 0.0},
		"limit too large": {"limit_usd": 1000000.0},
		"limit no number": {"limit_usd": math.NaN()},
		"over a day":      {"limit_usd": 1.0, "ttl": "24h1s"},
		"no life":         {"limit_usd": 1.0, "ttl": 0},
	} {
		if _, err := e.do(logical.UpdateOperation, "roles/agent", data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	e.must(logical.UpdateOperation, "roles/agent", map[string]any{"limit_usd": 0.5})
	if got := e.must(logical.ReadOperation, "roles/agent", nil).Data; got["ttl"] != int64(3600) || got["limit_usd"] != 0.5 {
		t.Fatalf("role is %v", got)
	}
	if got := e.must(logical.ListOperation, "roles/", nil).Data["keys"]; fmt.Sprint(got) != "[agent]" {
		t.Fatalf("roles are %v", got)
	}
	e.must(logical.DeleteOperation, "roles/agent", nil)
	if got := e.must(logical.ReadOperation, "roles/agent", nil); got != nil {
		t.Fatalf("deleted role is %v", got.Data)
	}
}

func TestUnknownFieldsAreRefused(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	for path, data := range map[string]map[string]any{
		"roles/agent": {"limit_usd": 1.0, "tll": "5m"},
		"config":      {"management_key": goodKey, "managment_key": otherKey},
	} {
		_, err := e.do(logical.UpdateOperation, path, data)
		if err == nil || !strings.Contains(err.Error(), "tll") && !strings.Contains(err.Error(), "managment_key") {
			t.Errorf("%s: error is %v", path, err)
		}
		if got := e.must(logical.ReadOperation, path, nil); got != nil {
			t.Errorf("%s was stored: %v", path, got.Data)
		}
	}
	for path, op := range map[string]logical.Operation{"roles/": logical.ListOperation, "creds/agent": logical.ReadOperation} {
		if _, err := e.do(op, path, map[string]any{"limti": 1}); err == nil || !strings.Contains(err.Error(), "limti") {
			t.Errorf("%s: error is %v", path, err)
		}
	}
}

func TestRoleKeepsItsTTL(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	e.must(logical.UpdateOperation, "roles/agent", map[string]any{"limit_usd": 1.0, "ttl": "5m"})
	e.must(logical.UpdateOperation, "roles/agent", map[string]any{"limit_usd": 2.0})
	if got := e.must(logical.ReadOperation, "roles/agent", nil).Data; got["ttl"] != int64(300) || got["limit_usd"] != 2.0 {
		t.Fatalf("role is %v", got)
	}
}

func TestKeyEndsWithItsLease(t *testing.T) {
	for name, tc := range map[string]struct{ mountMax, want time.Duration }{
		"limit of the role":  {48 * time.Hour, 24 * time.Hour},
		"limit of the mount": {2 * time.Hour, 2 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEngine(t, tc.mountMax)
			e.setup()
			before := time.Now().Truncate(time.Second)
			resp := e.must(logical.ReadOperation, "creds/agent", nil)
			if resp.Data["key"] != "api-key-1" || resp.Secret.TTL != tc.want || resp.Secret.MaxTTL != tc.want || resp.Secret.Renewable {
				t.Fatalf("lease is %+v", resp.Secret)
			}
			sent := e.fake.keys["hash-1"]
			expires, err := time.Parse(time.RFC3339, sent.ExpiresAtUTC)
			if err != nil || expires.Before(before.Add(tc.want)) || expires.After(time.Now().Add(tc.want)) {
				t.Fatalf("key expires at %q, %v", sent.ExpiresAtUTC, err)
			}
			if sent.LimitUSD != 0.5 || !sent.IncludeBYOK || sent.Name != "openbao-agent" {
				t.Fatalf("sent %+v", sent)
			}
		})
	}
}

func TestManyRequestsAtOnce(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	e.setup()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := e.do(logical.ReadOperation, "creds/agent", nil); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(e.fake.keys) != 20 {
		t.Fatalf("%d keys were made", len(e.fake.keys))
	}
}

func TestOnlyTheActiveNodeMakesKeys(t *testing.T) {
	for name, state := range map[string]consts.ReplicationState{
		"standby":   consts.ReplicationPerformanceStandby,
		"secondary": consts.ReplicationPerformanceSecondary,
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEngine(t, 48*time.Hour)
			e.setup()
			e.System().(*logical.StaticSystemView).ReplicationStateVal = state
			_, err := e.do(logical.ReadOperation, "creds/agent", nil)
			if e.fake.made != 0 || !errors.Is(err, logical.ErrReadOnly) { // the store sends the call to the active node
				t.Fatalf("%d keys were made, error is %v", e.fake.made, err)
			}
		})
	}
}

func TestRevoke(t *testing.T) {
	for name, tc := range map[string]struct {
		before  func(*fakeOpenRouter)
		fails   bool
		retry   bool
		timeout time.Duration
	}{
		"key is there":     {before: func(*fakeOpenRouter) {}},
		"key already gone": {before: func(f *fakeOpenRouter) { clear(f.keys) }},
		"key gone, long answer": {before: func(f *fakeOpenRouter) {
			f.answer, f.answerBody = http.StatusNotFound, strings.Repeat("x", maxResponseBytes+1)
			clear(f.keys)
		}},
		"too many calls":                 {before: func(f *fakeOpenRouter) { f.answer = http.StatusTooManyRequests }, fails: true},
		"key refused":                    {before: func(f *fakeOpenRouter) { f.answer = http.StatusForbidden }, fails: true},
		"unauthorized then retry":        {before: func(f *fakeOpenRouter) { f.answer = http.StatusUnauthorized }, fails: true, retry: true},
		"server error then retry":        {before: func(f *fakeOpenRouter) { f.answer = http.StatusInternalServerError }, fails: true, retry: true},
		"service unavailable then retry": {before: func(f *fakeOpenRouter) { f.answer = http.StatusServiceUnavailable }, fails: true, retry: true},
		"late response then retry":       {before: func(f *fakeOpenRouter) { f.delay = 200 * time.Millisecond }, fails: true, retry: true, timeout: 100 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEngine(t, 48*time.Hour)
			e.setup()
			secret := e.must(logical.ReadOperation, "creds/agent", nil).Secret
			tc.before(e.fake)
			if tc.timeout != 0 {
				previousClient := httpClient
				limitedClient := *httpClient
				limitedClient.Timeout = tc.timeout
				httpClient = &limitedClient
				t.Cleanup(func() { httpClient = previousClient })
			}
			_, err := e.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.RevokeOperation, Storage: e.storage, Secret: secret,
			})
			if (err != nil) != tc.fails {
				t.Fatalf("error is %v", err)
			}
			if tc.retry {
				e.fake.Lock()
				e.fake.answer = 0
				e.fake.delay = 0
				e.fake.Unlock()
				_, err := e.HandleRequest(context.Background(), &logical.Request{
					Operation: logical.RevokeOperation, Storage: e.storage, Secret: secret,
				})
				if err != nil {
					t.Fatalf("second revoke failed: %v", err)
				}
			}
			if (!tc.fails || tc.retry) && len(e.fake.keys) != 0 {
				t.Fatal("the key is still there")
			}
		})
	}
}

func TestManagementKeyFollowsNoRedirect(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("the other server got a request, with a key: %t", r.Header.Get("Authorization") != "")
	}))
	defer other.Close()
	redirects := httptest.NewTLSServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer redirects.Close()
	config := e.config(goodKey)
	config["address"] = redirects.URL
	// Every httptest TLS server has the same certificate, so ca_cert holds for this one too.
	if _, err := e.do(logical.UpdateOperation, "config", config); err == nil || !strings.Contains(err.Error(), "status 307") {
		t.Fatalf("a redirect is not refused as one: %v", err)
	}
}

func TestCACertReplacesTheSystemCertificates(t *testing.T) {
	_, _, caCert := newFake(t)
	client, err := (&config{CACert: caCert}).client()
	if err != nil {
		t.Fatal(err)
	}
	only := x509.NewCertPool()
	only.AppendCertsFromPEM([]byte(caCert))
	transport := client.Transport.(*http.Transport)
	if !transport.TLSClientConfig.RootCAs.Equal(only) || transport.TLSClientConfig.InsecureSkipVerify ||
		transport.Proxy == nil || client.CheckRedirect == nil || client.Timeout == 0 {
		t.Fatal("the client for ca_cert trusts other certificates, or lost the proxy, the redirect rule or the time limit")
	}
}

// The key hash from OpenRouter goes into the path of the call that deletes the key.
func TestKeyHashThatChangesAPathIsRefused(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	e.setup()
	secret := e.must(logical.ReadOperation, "creds/agent", nil).Secret
	e.fake.answer = http.StatusOK
	for _, hash := range []string{"..", ".", "a/b"} {
		e.fake.answerBody = fmt.Sprintf(`{"key":"k","data":{"hash":%q}}`, hash)
		if _, err := e.do(logical.ReadOperation, "creds/agent", nil); err == nil {
			t.Fatalf("a key with the hash %q was handed out", hash)
		}
		secret.InternalData["hash"] = hash
		if _, err := e.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.RevokeOperation, Storage: e.storage, Secret: secret,
		}); err == nil {
			t.Fatalf("a lease with the hash %q was sent to OpenRouter", hash)
		}
	}
}

func TestErrorsHoldNoKey(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	if _, err := e.do(logical.ReadOperation, "creds/agent", nil); err == nil {
		t.Fatal("an unknown role gave a key")
	}
	e.setup()
	e.fake.answer = http.StatusInternalServerError
	_, credsErr := e.do(logical.ReadOperation, "creds/agent", nil)
	_, configErr := e.do(logical.UpdateOperation, "config", e.config(otherKey))
	for _, err := range []error{credsErr, configErr} {
		if err == nil || strings.Contains(err.Error(), "leaked") || strings.Contains(err.Error(), "management-") {
			t.Fatalf("error is %v", err)
		}
	}
	e.fake.answer = 0
	e.must(logical.DeleteOperation, "config", nil)
	if _, err := e.do(logical.ReadOperation, "creds/agent", nil); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("without a config the error is %v", err)
	}
}

// TestPathsComplete checks that every path carries what the API documentation and policies need.
func TestPathsComplete(t *testing.T) {
	names := map[string]bool{}
	for _, p := range newBackend().Paths {
		t.Run(p.Pattern, func(t *testing.T) {
			if p.HelpSynopsis == "" || p.HelpDescription == "" {
				t.Error("synopsis or description is missing")
			}
			if p.DisplayAttrs == nil || p.DisplayAttrs.OperationPrefix == "" || len(p.Operations) == 0 {
				t.Fatal("operations or their names are missing")
			}
			for name, field := range p.Fields {
				if field.Description == "" {
					t.Errorf("field %q has no description", name)
				}
			}
			for op, handler := range p.Operations {
				props := handler.Properties()
				if len(props.Responses) == 0 {
					t.Errorf("operation %q declares no response", op)
				}
				name := p.DisplayAttrs.OperationVerb + " " + p.DisplayAttrs.OperationSuffix
				if attrs := props.DisplayAttrs; attrs != nil {
					name = cmp.Or(attrs.OperationVerb, p.DisplayAttrs.OperationVerb) + " " + cmp.Or(attrs.OperationSuffix, p.DisplayAttrs.OperationSuffix)
				}
				if names[name] {
					t.Errorf("operation name %q is used twice", name)
				}
				names[name] = true
			}
			if p.Operations[logical.DeleteOperation] != nil && (p.Operations[logical.CreateOperation] == nil || p.ExistenceCheck == nil) {
				t.Error("a stored object needs a create operation and an existence check")
			}
			if p.Operations[logical.ListOperation] != nil && (p.Fields["after"] == nil || p.Fields["limit"] == nil) {
				t.Error("the list is not paged")
			}
		})
	}
}

func TestRoleExistenceCheck(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	path := e.pathRole()
	data := &framework.FieldData{Raw: map[string]any{"name": "agent"}, Schema: path.Fields}
	req := &logical.Request{Storage: e.storage}
	exists, err := path.ExistenceCheck(context.Background(), req, data)
	if err != nil || exists {
		t.Fatalf("before write: exists %t, error %v", exists, err)
	}
	e.must(logical.CreateOperation, "roles/agent", map[string]any{"limit_usd": 1.0})
	exists, err = path.ExistenceCheck(context.Background(), req, data)
	if err != nil || !exists {
		t.Fatalf("after write: exists %t, error %v", exists, err)
	}
}

func TestRoleListStartsAfterName(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	for _, name := range []string{"alpha", "bravo", "charlie"} {
		e.must(logical.CreateOperation, "roles/"+name, map[string]any{"limit_usd": 1.0})
	}
	got := e.must(logical.ListOperation, "roles/", map[string]any{"after": "alpha", "limit": 1}).Data["keys"]
	if fmt.Sprint(got) != "[bravo]" {
		t.Fatalf("page after alpha is %v", got)
	}
}

func TestConcurrentRoleWritesKeepMergedTTL(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	physicalStorage, err := inmem.NewInmem(nil, nil)
	if err != nil {
		t.Fatal("transactional storage setup failed")
	}
	e.storage = logical.NewLogicalStorage(physicalStorage)
	e.must(logical.CreateOperation, "roles/agent", map[string]any{"limit_usd": 1.0, "ttl": "5m"})
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			<-start
			data := map[string]any{"limit_usd": 1.0}
			if i == 0 {
				data["ttl"] = "10m"
			}
			if _, err := e.do(logical.UpdateOperation, "roles/agent", data); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	if got := e.must(logical.ReadOperation, "roles/agent", nil).Data["ttl"]; got != int64(600) {
		t.Fatalf("role ttl is %v", got)
	}
}

func TestProviderResponseTooLarge(t *testing.T) {
	e := newTestEngine(t, 48*time.Hour)
	e.fake.answer = http.StatusOK
	e.fake.answerBody = strings.Repeat("x", maxResponseBytes+1)
	if _, err := e.do(logical.UpdateOperation, "config", e.config(goodKey)); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatal("oversized provider answer was accepted")
	}
}
