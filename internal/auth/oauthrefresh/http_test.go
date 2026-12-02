package oauthrefresh

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRefreshDropsResponseWithoutReplay(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
	}))
	defer s.Close()
	ctx, attempt := WithAttempt(t.Context())
	for range 2 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, strings.NewReader("refresh_token=fixture"))
		if _, err := Do(s.Client(), req, "fixture"); !errors.Is(err, ErrRelogin) {
			t.Fatalf("refresh = %v, want re-login", err)
		}
	}
	if calls.Load() != 1 || RetryAllowed(ctx, "fixture") || !attempt.Unresolved(false) {
		t.Fatalf("calls=%d, retry=%v, unresolved=%v", calls.Load(), RetryAllowed(ctx, "fixture"), attempt.Unresolved(false))
	}
}

func TestRefreshOnlyRetriesWhenStandardTransportNeverGotConnection(t *testing.T) {
	ctx, attempt := WithAttempt(t.Context())
	var dials atomic.Int32
	dialError := errors.New("fixture: no connection")
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, dialError
	}}
	for range 2 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:1", strings.NewReader("fixture"))
		if _, err := Do(&http.Client{Transport: tr}, req, "fixture"); !errors.Is(err, dialError) {
			t.Fatalf("pre-send error = %v", err)
		}
	}
	if dials.Load() != 2 || !RetryAllowed(ctx, "fixture") || attempt.Unresolved(false) {
		t.Fatalf("dials=%d, retry=%v, unresolved=%v", dials.Load(), RetryAllowed(ctx, "fixture"), attempt.Unresolved(false))
	}
}

func TestRefreshClassifiesCompleteProviderResponses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		body       string
		unresolved bool
	}{
		{"success", 200, `{"access_token":"fixture"}`, false},
		{"definite rejection", 400, `{"error":"invalid_grant"}`, false},
		{"server error after possible commit", 503, `{"error":"unavailable"}`, true},
		{"malformed success", 200, `{`, true},
		{"redirect", 307, ``, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Location", "/other")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer s.Close()
			ctx, a := WithAttempt(t.Context())
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, strings.NewReader("fixture"))
			resp, _ := Do(s.Client(), req, "fixture")
			if resp != nil {
				_ = resp.Body.Close()
			}
			if a.Unresolved(true) != tc.unresolved || RetryAllowed(ctx, "fixture") || requests.Load() != 1 {
				t.Fatalf("unresolved = %v, retry = %v, requests = %d", a.Unresolved(true), RetryAllowed(ctx, "fixture"), requests.Load())
			}
		})
	}
}
