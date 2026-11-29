package executor

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestCodexHTTPStrictRequestFields(t *testing.T) {
	modelRule := []config.PayloadModelRule{{Name: "gpt-5.6-sol", Protocol: "codex"}}
	for _, tc := range []struct {
		name, fields, rejected, wantBudget string
		strict                             bool
		rules                              config.PayloadConfig
	}{
		{name: "continuation", fields: `,"previous_response_id":"resp_previous"`, rejected: "previous_response_id", strict: true},
		{name: "clamped budget", fields: `,"max_output_tokens":1`, rejected: "max_output_tokens", strict: true},
		{name: "unchanged budget", fields: `,"max_output_tokens":512`, wantBudget: "512", strict: true},
		{name: "filtered budget", fields: `,"max_output_tokens":512`, rejected: "max_output_tokens", strict: true,
			rules: config.PayloadConfig{Filter: []config.PayloadFilterRule{{Models: modelRule, Params: []string{"max_output_tokens"}}}}},
		{name: "filtered effort", fields: `,"reasoning":{"effort":"low"}`, rejected: "reasoning.effort", strict: true,
			rules: config.PayloadConfig{Filter: []config.PayloadFilterRule{{Models: modelRule, Params: []string{"reasoning.effort"}}}}},
		{name: "overridden summary", fields: `,"reasoning":{"summary":"auto"}`, rejected: "reasoning.summary", strict: true,
			rules: config.PayloadConfig{Override: []config.PayloadRule{{Models: modelRule, Params: map[string]any{"reasoning.summary": "detailed"}}}}},
		{name: "default behavior", fields: `,"previous_response_id":"resp_previous","max_output_tokens":1`, wantBudget: "16"},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", tc.name, stream), func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					if got := ojson.GetBytes(body, "max_output_tokens").Raw; got != tc.wantBudget {
						t.Errorf("upstream max_output_tokens = %q, want %q", got, tc.wantBudget)
					}
					if ojson.GetBytes(body, "previous_response_id").Exists() {
						t.Errorf("unexpected upstream continuation: %s", body)
					}
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_test\",\"output\":[],\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n")
				}))
				defer server.Close()
				executor := NewCodexExecutor(&config.Config{Codex: config.CodexConfig{StrictRequestFields: tc.strict}, Payload: tc.rules})
				req := cliproxyexecutor.Request{Model: "gpt-5.6-sol", Payload: []byte(`{"model":"gpt-5.6-sol","input":"Hi"` + tc.fields + `}`)}
				opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Stream: stream}
				auth := codexTestAuth(server.URL)
				var err error
				if stream {
					result, errStream := executor.ExecuteStream(t.Context(), auth, req, opts)
					err = errStream
					if result != nil {
						for chunk := range result.Chunks {
							if chunk.Err != nil {
								t.Error(chunk.Err)
							}
						}
					}
				} else {
					_, err = executor.Execute(t.Context(), auth, req, opts)
				}
				if tc.rejected != "" {
					var status interface{ StatusCode() int }
					if !errors.As(err, &status) || status.StatusCode() != http.StatusBadRequest || !strings.Contains(err.Error(), tc.rejected) {
						t.Errorf("error = %v, want 400 naming %s", err, tc.rejected)
					}
					if got := calls.Load(); got != 0 {
						t.Errorf("rejected request reached upstream %d time(s)", got)
					}
				} else if got := calls.Load(); err != nil || got != 1 {
					t.Errorf("accepted request: err=%v, upstream calls=%d, want nil and 1", err, got)
				}
			})
		}
	}
}
