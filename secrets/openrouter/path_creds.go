// SPDX-License-Identifier: MPL-2.0

package openrouter

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func (b *backend) pathCreds() *framework.Path {
	return &framework.Path{
		Pattern:      "creds/" + framework.GenericNameRegex("name"),
		HelpSynopsis: "Make a new API key for a role.",
		Fields:       map[string]*framework.FieldSchema{"name": {Type: framework.TypeString, Description: "Name of the role"}},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.credsRead,
				// Only the active node can store what the provider hands out.
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
			},
		},
	}
}

// secretKey has no Renew: the expiry at OpenRouter is set when the key is made.
func (b *backend) secretKey() *framework.Secret {
	return &framework.Secret{
		Type:   "openrouter_key",
		Fields: map[string]*framework.FieldSchema{"key": {Type: framework.TypeString, Description: "OpenRouter API key"}},
		Revoke: b.credsRevoke,
	}
}

type createRequest struct {
	Name         string  `json:"name"`
	LimitUSD     float64 `json:"limit"`
	IncludeBYOK  bool    `json:"include_byok_in_limit"`
	ExpiresAtUTC string  `json:"expires_at"`
}

func (b *backend) credsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	r, err := getRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return logical.ErrorResponse("unknown role %q", name), nil
	}
	c, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	// A key that is made but never handed out, after a crash for example, ends by this expiry.
	ttl := min(r.TTL, b.System().MaxLeaseTTL())
	var made struct {
		Key  string `json:"key"`
		Data struct {
			Hash string `json:"hash"`
		} `json:"data"`
	}
	if err := b.call(ctx, c.ManagementKey, http.MethodPost, "/keys", createRequest{
		Name:         "openbao-" + name,
		LimitUSD:     r.LimitUSD,
		IncludeBYOK:  true,
		ExpiresAtUTC: time.Now().Add(ttl).UTC().Format(time.RFC3339),
	}, &made); err != nil {
		return nil, err
	}
	if made.Key == "" || made.Data.Hash == "" {
		return nil, errors.New("openrouter answered without a key")
	}

	resp := b.Secret("openrouter_key").Response(
		map[string]any{"key": made.Key},
		map[string]any{"hash": made.Data.Hash},
	)
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = ttl
	return resp, nil
}

func (b *backend) credsRevoke(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	hash, _ := req.Secret.InternalData["hash"].(string)
	if hash == "" {
		return nil, errors.New("the lease holds no key hash")
	}
	c, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	err = b.call(ctx, c.ManagementKey, http.MethodDelete, "/keys/"+url.PathEscape(hash), nil, nil)
	var status statusError
	if errors.As(err, &status) && status.status == http.StatusNotFound {
		return nil, nil // somebody deleted the key: the lease has nothing left to end
	}
	return nil, err
}
