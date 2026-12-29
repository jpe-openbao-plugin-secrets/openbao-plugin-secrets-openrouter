// SPDX-License-Identifier: MPL-2.0

package openrouter

import (
	"context"
	"net/http"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	rolePrefix = "roles/"
	maxTTL     = 24 * time.Hour
)

type role struct {
	TTL      time.Duration `json:"ttl"`
	LimitUSD float64       `json:"limit_usd"`
}

func (b *backend) pathRoles() *framework.Path {
	return &framework.Path{
		Pattern:         rolePrefix + "?$",
		HelpSynopsis:    "List the roles.",
		HelpDescription: "Lists stored role names. Use after and limit to page the results; the response contains the matching names.",
		DisplayAttrs:    &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationSuffix: "roles"},
		Fields: map[string]*framework.FieldSchema{
			"after": {Type: framework.TypeString, Description: "Name after which the list starts"},
			"limit": {Type: framework.TypeInt, Description: "How many names at most, all if not set"},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{
				Callback: b.roleList,
				Summary:  "List role names",
				Responses: map[int][]framework.Response{http.StatusOK: {{
					Description: "The role names on this page.",
					Fields: map[string]*framework.FieldSchema{
						"keys": {Type: framework.TypeStringSlice, Description: "Role names"},
					},
				}}},
				DisplayAttrs: &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "list", OperationSuffix: "roles"},
			},
		},
	}
}

func (b *backend) pathRole() *framework.Path {
	return &framework.Path{
		Pattern:         rolePrefix + framework.GenericNameRegex("name"),
		HelpSynopsis:    "Set how long the keys of a role live and what each may spend.",
		HelpDescription: "Stores a role's spending limit and key lifetime. A write requires limit_usd and may include ttl; reads return both values.",
		DisplayAttrs:    &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationSuffix: "role"},
		Fields: map[string]*framework.FieldSchema{
			"name": {Type: framework.TypeString, Description: "Name of the role"},
			"ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Life of a key, at most 24 hours",
				Default:     3600,
			},
			"limit_usd": {
				Type:        framework.TypeFloat,
				Description: "What one key may spend, in US dollars",
				Required:    true,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.roleRead,
				Summary:  "Read role settings",
				Responses: map[int][]framework.Response{http.StatusOK: {{
					Description: "The role's lifetime and spending limit.",
					Fields: map[string]*framework.FieldSchema{
						"ttl":       {Type: framework.TypeInt64, Description: "Life of a key, in seconds"},
						"limit_usd": {Type: framework.TypeFloat, Description: "What one key may spend, in US dollars"},
					},
				}}, http.StatusNoContent: {{Description: "The role does not exist."}}},
				DisplayAttrs: &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "read", OperationSuffix: "role"},
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.roleWrite,
				Summary:  "Create role settings",
				Responses: map[int][]framework.Response{http.StatusNoContent: {{
					Description: "The role was stored.",
				}}},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
				DisplayAttrs:                &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "create", OperationSuffix: "role"},
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.roleWrite,
				Summary:  "Update role settings",
				Responses: map[int][]framework.Response{http.StatusNoContent: {{
					Description: "The role was stored.",
				}}},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
				DisplayAttrs:                &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "update", OperationSuffix: "role"},
			},
			logical.DeleteOperation: &framework.PathOperation{
				Callback: b.roleDelete,
				Summary:  "Delete role settings",
				Responses: map[int][]framework.Response{http.StatusNoContent: {{
					Description: "The role was deleted.",
				}}},
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
				DisplayAttrs:                &framework.DisplayAttributes{OperationPrefix: "openrouter", OperationVerb: "delete", OperationSuffix: "role"},
			},
		},
		ExistenceCheck: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
			r, err := getRole(ctx, req.Storage, d.Get("name").(string))
			return r != nil, err
		},
	}
}

func (b *backend) roleList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, d); resp != nil {
		return resp, nil
	}
	after := d.Get("after").(string)
	limit := d.Get("limit").(int)
	if limit <= 0 {
		limit = -1
	}
	names, err := req.Storage.ListPage(ctx, rolePrefix, after, limit)
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(names), nil
}

func (b *backend) roleRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	r, err := getRole(ctx, req.Storage, d.Get("name").(string))
	if err != nil || r == nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]any{"ttl": int64(r.TTL.Seconds()), "limit_usd": r.LimitUSD}}, nil
}

func (b *backend) roleWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, d); resp != nil {
		return resp, nil
	}
	limitUSD := d.Get("limit_usd").(float64)
	// The range OpenRouter accepts; written so that NaN is refused too.
	if !(limitUSD >= 0.000001 && limitUSD < 1000000) {
		return logical.ErrorResponse("limit_usd must be at least 0.000001 and below 1000000"), nil
	}
	name := d.Get("name").(string)
	ttl, ttlGiven := d.GetOk("ttl")
	invalidTTL := false
	b.roleLock.Lock()
	defer b.roleLock.Unlock()
	err := logical.WithTransaction(ctx, req.Storage, func(s logical.Storage) error {
		r := role{TTL: time.Duration(d.Get("ttl").(int)) * time.Second, LimitUSD: limitUSD}
		if ttlGiven {
			r.TTL = time.Duration(ttl.(int)) * time.Second
		} else {
			old, err := getRole(ctx, s, name)
			if err != nil {
				return err
			}
			if old != nil {
				r.TTL = old.TTL
			}
		}
		if r.TTL <= 0 || r.TTL > maxTTL {
			invalidTTL = true
			return nil
		}
		entry, err := logical.StorageEntryJSON(rolePrefix+name, r)
		if err != nil {
			return err
		}
		return s.Put(ctx, entry)
	})
	if err != nil {
		return nil, err
	}
	if invalidTTL {
		return logical.ErrorResponse("ttl must be between 1 second and 24 hours"), nil
	}
	return nil, nil
}

func (b *backend) roleDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, rolePrefix+d.Get("name").(string))
}

func getRole(ctx context.Context, s logical.Storage, name string) (*role, error) {
	entry, err := s.Get(ctx, rolePrefix+name)
	if err != nil || entry == nil {
		return nil, err
	}
	r := new(role)
	return r, entry.DecodeJSON(r)
}
