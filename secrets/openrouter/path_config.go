// SPDX-License-Identifier: MPL-2.0

package openrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	configPath     = "config"
	defaultAddress = "https://openrouter.ai/api/v1"
)

type config struct {
	Address       string `json:"address"`
	CACert        string `json:"ca_cert"`
	ManagementKey string `json:"management_key"`
}

func (b *backend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern:         configPath,
		HelpSynopsis:    "Set the management key. OpenRouter has to accept it before it replaces the old one.",
		HelpDescription: "Stores address, ca_cert and the required management_key after checking the key with OpenRouter. Every write replaces all three. Reads return a short fingerprint instead of the key.",
		DisplayAttrs:    &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationSuffix: "config"},
		Fields: map[string]*framework.FieldSchema{
			"address": {
				Type:        framework.TypeString,
				Description: "Base URL of the OpenRouter API: https, without user, query, fragment, percent sign or dot segment.",
				Default:     defaultAddress,
			},
			"ca_cert": {
				Type:        framework.TypeString,
				Description: "PEM certificates to trust for the address instead of the system's. Optional.",
			},
			"management_key": {
				Type:         framework.TypeString,
				Description:  "OpenRouter management key, best limited to one workspace. Reading never shows it.",
				Required:     true,
				DisplayAttrs: &framework.DisplayAttributes{Sensitive: true},
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.configRead,
				Summary:  "Read the configuration",
				Responses: map[int][]framework.Response{http.StatusOK: {{
					Description: "The address, the trusted certificates and the fingerprint of the stored management key.",
					Fields: map[string]*framework.FieldSchema{
						"address":     {Type: framework.TypeString, Description: "Base URL of the OpenRouter API"},
						"ca_cert":     {Type: framework.TypeString, Description: "PEM certificates trusted for the address"},
						"fingerprint": {Type: framework.TypeString, Description: "Short fingerprint of the management key"},
					},
				}}, http.StatusNoContent: {{Description: "No management key is configured."}}},
				DisplayAttrs: &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "read", OperationSuffix: "config"},
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.configWrite,
				Summary:  "Create the management key configuration",
				Responses: map[int][]framework.Response{http.StatusNoContent: {{
					Description: "The management key was stored.",
				}}},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
				DisplayAttrs:                &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "create", OperationSuffix: "config"},
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.configWrite,
				Summary:  "Update the management key configuration",
				Responses: map[int][]framework.Response{http.StatusNoContent: {{
					Description: "The management key was stored.",
				}}},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
				DisplayAttrs:                &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "update", OperationSuffix: "config"},
			},
			logical.DeleteOperation: &framework.PathOperation{
				Callback: b.configDelete,
				Summary:  "Delete the management key configuration",
				Responses: map[int][]framework.Response{http.StatusNoContent: {{
					Description: "The management key configuration was deleted.",
				}}},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
				DisplayAttrs:                &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "delete", OperationSuffix: "config"},
			},
		},
		ExistenceCheck: func(ctx context.Context, req *logical.Request, _ *framework.FieldData) (bool, error) {
			entry, err := req.Storage.Get(ctx, configPath)
			return entry != nil, err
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
	return &logical.Response{Data: map[string]any{
		"address": c.Address, "ca_cert": c.CACert, "fingerprint": hex.EncodeToString(sum[:6]),
	}}, nil
}

func (b *backend) configWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, d); resp != nil {
		return resp, nil
	}
	c := config{
		Address:       d.Get("address").(string),
		CACert:        d.Get("ca_cert").(string),
		ManagementKey: d.Get("management_key").(string),
	}
	c.Address = strings.TrimSuffix(c.Address, "/")
	// Every call appends its path to the address: a query, a fragment or a dot segment, also an escaped one, would change where the call
	// goes, and a user would show in every config read.
	if u, err := url.Parse(c.Address); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		strings.ContainsAny(c.Address, "?#%") || strings.TrimSuffix(u.JoinPath().Path, "/") != u.Path {
		return logical.ErrorResponse("address has to be an https:// URL without user, query, fragment, percent sign or dot segment"), nil
	}
	if c.ManagementKey == "" {
		return logical.ErrorResponse("management_key is required"), nil
	}
	var key struct {
		Data struct {
			IsManagementKey bool `json:"is_management_key"`
		} `json:"data"`
	}
	if err := c.call(ctx, c.ManagementKey, http.MethodGet, "/key", nil, &key); err != nil {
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
	// An entry stored before address existed holds none: it keeps the default.
	c := &config{Address: defaultAddress}
	return c, entry.DecodeJSON(c)
}
