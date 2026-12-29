// SPDX-License-Identifier: MPL-2.0

package openrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

var httpClient = &http.Client{
	Timeout: 15 * time.Second,
	// The management key goes to OpenRouter only: a redirect counts as an error.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// statusError names the call and the status only: an answer of OpenRouter can hold a key.
type statusError struct {
	call   string
	status int
}

func (e statusError) Error() string {
	return fmt.Sprintf("openrouter answered %s with status %d", e.call, e.status)
}

// call sends one request with the management key and decodes a good answer into out, unless out is nil.
func (b *backend) call(ctx context.Context, managementKey, method, path string, in, out any) error {
	var body bytes.Buffer
	if in != nil {
		if err := json.NewEncoder(&body).Encode(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, b.baseURL+path, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+managementKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return statusError{call: method, status: resp.StatusCode}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
