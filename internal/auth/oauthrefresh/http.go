// Package oauthrefresh makes a journaled OAuth grant a non-replayable HTTP operation.
package oauthrefresh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
)

var ErrRelogin = errors.New("OAuth refresh outcome uncertain: re-login required")

var errInvalidResponse = errors.New("OAuth refresh response did not contain an access token")

type contextKey struct{}
type attemptStarterKey struct{}

// AttemptStarter is called by Do immediately before a refresh grant is sent.
// It may return a context carrying a durable journal attempt.
type AttemptStarter func(context.Context) (context.Context, error)

// WithAttemptStarter installs a starter that Do invokes before sending a grant.
func WithAttemptStarter(ctx context.Context, starter AttemptStarter) context.Context {
	return context.WithValue(ctx, attemptStarterKey{}, starter)
}

// WithAttemptValue binds an existing attempt to ctx.
func WithAttemptValue(ctx context.Context, attempt *Attempt) context.Context {
	return context.WithValue(ctx, contextKey{}, attempt)
}

type outcome uint8

const (
	unknown outcome = iota + 1
	unsent
	rejected
	answered
)

// Attempt tracks each refresh-token grant in a credential. Codex can use two.
// An incomplete response in either grant poisons the whole credential.
type Attempt struct {
	mu      sync.Mutex
	results map[string]outcome
}

func WithAttempt(ctx context.Context) (context.Context, *Attempt) {
	a := &Attempt{results: make(map[string]outcome)}
	return context.WithValue(ctx, contextKey{}, a), a
}

func FromContext(ctx context.Context) *Attempt {
	if ctx == nil {
		return nil
	}
	a, _ := ctx.Value(contextKey{}).(*Attempt)
	return a
}

// FlightKey keeps a journaled exchange separate from unjournaled SDK calls.
func FlightKey(ctx context.Context, key string) string {
	if a := FromContext(ctx); a != nil {
		return fmt.Sprintf("%p:%s", a, key)
	}
	return key
}

func Digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// Unresolved reports whether any grant could have rotated without a result the
// caller can persist. A caller error after a successful grant is unresolved too.
func (a *Attempt) Unresolved(success bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, result := range a.results {
		if result == unknown || (!success && result == answered) {
			return true
		}
	}
	return false
}

func RetryAllowed(ctx context.Context, token string) bool {
	a := FromContext(ctx)
	if a == nil {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.results[Digest(token)] == unsent
}

// Do is used only for refresh grants, not the initial login exchange. Under a
// journal it disables redirects and body replay, including inside net/http.
func Do(client *http.Client, req *http.Request, token string) (*http.Response, error) {
	reqCtx := req.Context()
	if starter, ok := reqCtx.Value(attemptStarterKey{}).(AttemptStarter); ok && starter != nil && token != "" {
		newCtx, err := starter(reqCtx)
		if err != nil {
			return nil, err
		}
		if newCtx != nil && newCtx != reqCtx {
			req = req.WithContext(newCtx)
			reqCtx = newCtx
		}
	}
	a := FromContext(reqCtx)
	if a == nil || token == "" {
		return client.Do(req)
	}
	gen := Digest(token)
	a.mu.Lock()
	if prior := a.results[gen]; prior != 0 && prior != unsent {
		a.mu.Unlock()
		return nil, ErrRelogin
	}
	a.results[gen] = unknown
	a.mu.Unlock()
	set := func(result outcome) {
		a.mu.Lock()
		a.results[gen] = result
		a.mu.Unlock()
	}

	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport := c.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	_, standardTransport := transport.(*http.Transport)
	var gotConn atomic.Bool
	req = req.Clone(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { gotConn.Store(true) },
	}))
	req.GetBody = nil
	req.Header.Del("Idempotency-Key")
	req.Header.Del("X-Idempotency-Key")
	resp, err := c.Do(req)
	if err != nil {
		// A standard transport without a connection cannot have sent the OAuth
		// POST. Once it has one (or the transport is opaque), even absent write
		// callbacks cannot rule out a partial write.
		if standardTransport && !gotConn.Load() {
			set(unsent)
			return nil, err
		}
		return nil, ErrRelogin
	}
	const maxResponse = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	_ = resp.Body.Close()
	if err != nil || len(body) > maxResponse {
		return nil, ErrRelogin
	}
	var reply struct {
		AccessToken string `json:"access_token"`
		APIKey      string `json:"api_key"`
		Error       string `json:"error"`
	}
	decoded := json.Unmarshal(body, &reply) == nil
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if !decoded || (reply.AccessToken == "" && reply.APIKey == "") {
			return nil, errInvalidResponse
		}
		set(answered)
	} else if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		if decoded {
			switch reply.Error {
			case "invalid_grant", "invalid_request", "invalid_client", "unauthorized_client", "unsupported_grant_type", "invalid_scope":
				set(rejected)
			}
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}
