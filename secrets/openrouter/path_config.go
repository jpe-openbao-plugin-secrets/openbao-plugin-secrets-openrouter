// SPDX-License-Identifier: MPL-2.0

package openrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const configPath = "config"

type config struct {
	ManagementKey string `json:"management_key"`
}

func (b *backend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern:      configPath,
		HelpSynopsis: "Set the management key. OpenRouter has to accept it before it replaces the old one.",
		Fields: map[string]*framework.FieldSchema{
			"management_key": {
				Type:         framework.TypeString,
				Description:  "OpenRouter management key, best limited to one workspace. Reading never shows it.",
				Required:     true,
				DisplayAttrs: &framework.DisplayAttributes{Sensitive: true},
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: b.configRead},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.configWrite},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.configDelete},
		},
	}
}

func (b *backend) configRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	c, err := getConfig(ctx, req.Storage)
	if errors.Is(err, errNoConfig) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(c.ManagementKey))
	return &logical.Response{Data: map[string]any{"fingerprint": hex.EncodeToString(sum[:6])}}, nil
}

func (b *backend) configWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, d); resp != nil {
		return resp, nil
	}
	c := config{ManagementKey: d.Get("management_key").(string)}
	if c.ManagementKey == "" {
		return logical.ErrorResponse("management_key is required"), nil
	}
	var key struct {
		Data struct {
			IsManagementKey bool `json:"is_management_key"`
		} `json:"data"`
	}
	if err := b.call(ctx, c.ManagementKey, http.MethodGet, "/key", nil, &key); err != nil {
		return nil, fmt.Errorf("nothing stored, the new key does not work: %w", err)
	}
	if !key.Data.IsManagementKey {
		return logical.ErrorResponse("nothing stored, this is not a management key"), nil
	}
	entry, err := logical.StorageEntryJSON(configPath, c)
	if err != nil {
		return nil, err
	}
	return nil, req.Storage.Put(ctx, entry)
}

func (b *backend) configDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, configPath)
}

var errNoConfig = errors.New("engine is not configured: write config first")

func getConfig(ctx context.Context, s logical.Storage) (*config, error) {
	entry, err := s.Get(ctx, configPath)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, errNoConfig
	}
	c := new(config)
	return c, entry.DecodeJSON(c)
}
