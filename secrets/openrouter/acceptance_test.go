// SPDX-License-Identifier: MPL-2.0

package openrouter

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestAcceptance(t *testing.T) {
	if os.Getenv("BAO_ACC") != "1" {
		t.Skip("set BAO_ACC=1 to run the OpenRouter acceptance test")
	}
	managementKey := os.Getenv("OPENROUTER_MANAGEMENT_KEY")
	if managementKey == "" {
		t.Fatal("OPENROUTER_MANAGEMENT_KEY is required when BAO_ACC=1")
	}

	ctx := context.Background()
	b := newBackend()
	if err := b.Setup(ctx, &logical.BackendConfig{
		System: &logical.StaticSystemView{DefaultLeaseTTLVal: time.Hour, MaxLeaseTTLVal: 24 * time.Hour},
	}); err != nil {
		t.Fatal("engine setup failed")
	}
	storage := &logical.InmemStorage{}
	var lease *logical.Secret
	t.Cleanup(func() {
		if lease == nil {
			return
		}
		if _, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.RevokeOperation, Storage: storage, Secret: lease}); err != nil {
			t.Error("lease cleanup failed")
		}
	})

	do := func(op logical.Operation, path string, data map[string]any) (*logical.Response, error) {
		resp, err := b.HandleRequest(ctx, &logical.Request{Operation: op, Path: path, Storage: storage, Data: data})
		if err == nil && resp != nil && resp.IsError() {
			err = resp.Error()
		}
		return resp, err
	}
	if _, err := do(logical.CreateOperation, "config", map[string]any{"management_key": managementKey}); err != nil {
		t.Fatalf("config write failed: %v", err)
	}
	if _, err := do(logical.CreateOperation, "roles/acceptance", map[string]any{"ttl": 600, "limit_usd": 0.01}); err != nil {
		t.Fatalf("role write failed: %v", err)
	}
	issued, err := do(logical.ReadOperation, "creds/acceptance", nil)
	if err != nil || issued == nil || issued.Secret == nil {
		t.Fatal("credential read failed")
	}
	lease = issued.Secret
	apiKey, ok := issued.Data["key"].(string)
	if !ok || apiKey == "" {
		t.Fatal("credential response has no key")
	}
	provider := &config{Address: defaultAddress}
	if err := provider.call(ctx, apiKey, http.MethodGet, "/key", nil, nil); err != nil {
		t.Fatalf("issued key was refused: %v", err)
	}

	if _, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.RevokeOperation, Storage: storage, Secret: lease}); err != nil {
		t.Fatal("lease revoke failed")
	}
	deadline := time.Now().Add(330 * time.Second)
	pollCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for {
		err := provider.call(pollCtx, apiKey, http.MethodGet, "/key", nil, nil)
		if err != nil {
			var status statusError
			if errors.As(err, &status) && status.status == http.StatusUnauthorized {
				break
			}
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("revoked key remained accepted for 330 seconds")
			}
			t.Fatalf("could not verify revoked key: %v", err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatal("revoked key remained accepted for 330 seconds")
		}
		timer := time.NewTimer(min(5*time.Second, remaining))
		select {
		case <-pollCtx.Done():
			timer.Stop()
			t.Fatal("revoked key remained accepted for 330 seconds")
		case <-timer.C:
		}
	}
}
