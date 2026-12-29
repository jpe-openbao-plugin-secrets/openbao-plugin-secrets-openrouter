// SPDX-License-Identifier: MPL-2.0

package openrouter

import (
	"context"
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
		Pattern:      rolePrefix + "?$",
		HelpSynopsis: "List the roles.",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: b.roleList},
		},
	}
}

func (b *backend) pathRole() *framework.Path {
	return &framework.Path{
		Pattern:      rolePrefix + framework.GenericNameRegex("name"),
		HelpSynopsis: "Set how long the keys of a role live and what each may spend.",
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
			logical.ReadOperation:   &framework.PathOperation{Callback: b.roleRead},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.roleWrite},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.roleDelete},
		},
	}
}

func (b *backend) roleList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	names, err := req.Storage.List(ctx, rolePrefix)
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
	r := role{TTL: time.Duration(d.Get("ttl").(int)) * time.Second, LimitUSD: d.Get("limit_usd").(float64)}
	if _, given := d.GetOk("ttl"); !given {
		old, err := getRole(ctx, req.Storage, d.Get("name").(string))
		if err != nil {
			return nil, err
		}
		if old != nil {
			r.TTL = old.TTL
		}
	}
	if r.TTL <= 0 || r.TTL > maxTTL {
		return logical.ErrorResponse("ttl must be between 1 second and 24 hours"), nil
	}
	// The range OpenRouter accepts; written so that NaN is refused too.
	if !(r.LimitUSD >= 0.000001 && r.LimitUSD < 1000000) {
		return logical.ErrorResponse("limit_usd must be at least 0.000001 and below 1000000"), nil
	}
	entry, err := logical.StorageEntryJSON(rolePrefix+d.Get("name").(string), r)
	if err != nil {
		return nil, err
	}
	return nil, req.Storage.Put(ctx, entry)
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
