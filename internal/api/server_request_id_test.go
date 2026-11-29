package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
)

func TestServerExposeRequestID(t *testing.T) {
	for _, tc := range []struct {
		name                string
		expose, passthrough bool
	}{
		{name: "disabled"},
		{name: "local ID", expose: true},
		{name: "preserve upstream ID slot", expose: true, passthrough: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServerWithConfig(t, &config.Config{SDKConfig: config.SDKConfig{ExposeRequestID: tc.expose, PassthroughHeaders: tc.passthrough}})
			for _, path := range []string{"/v1/request-id-test", "/request-id-test"} {
				var id string
				s.engine.POST(path, func(c *gin.Context) {
					id = logging.GetRequestID(c.Request.Context())
					c.Status(http.StatusBadRequest)
					c.Writer.Flush()
				})
				req := httptest.NewRequest(http.MethodPost, path, nil)
				req.Header.Set("X-Request-Id", "caller-supplied")
				rr := httptest.NewRecorder()
				s.engine.ServeHTTP(rr, req)
				if rr.Code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400", rr.Code)
				}
				wantLocal, wantStandard := "", ""
				if tc.expose && path == "/v1/request-id-test" {
					if id == "" || id == "caller-supplied" {
						t.Fatalf("invalid request log ID %q", id)
					}
					wantLocal = id
					if !tc.passthrough {
						wantStandard = id
					}
				}
				if got := rr.Result().Header.Get("X-CPA-Request-Id"); got != wantLocal {
					t.Errorf("%s X-CPA-Request-Id = %q, want %q", path, got, wantLocal)
				}
				if got := rr.Result().Header.Get("X-Request-Id"); got != wantStandard {
					t.Errorf("%s X-Request-Id = %q, want %q", path, got, wantStandard)
				}
			}
		})
	}
}
