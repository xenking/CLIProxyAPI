package executor

import (
	"net/http"

	"github.com/MoeForge/moego/ojson"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func (e *CodexExecutor) strictCodexHTTPSource(req cliproxyexecutor.Request, opts cliproxyexecutor.Options) []byte {
	if e.cfg == nil || !e.cfg.Codex.StrictRequestFields || (opts.SourceFormat != sdktranslator.FormatOpenAIResponse && opts.SourceFormat != sdktranslator.FormatCodex) {
		return nil
	}
	if len(opts.OriginalRequest) > 0 {
		return opts.OriginalRequest
	}
	return req.Payload
}

func rejectCodexHTTPContinuation(source []byte) error {
	if len(source) > 0 && ojson.GetBytesNoCopy(source, "previous_response_id").Exists() {
		return statusErr{code: http.StatusBadRequest, msg: "previous_response_id is unsupported on Codex HTTP Responses; send the required history in input"}
	}
	return nil
}

func validateCodexHTTPFields(source, outbound []byte) error {
	if len(source) == 0 {
		return nil
	}
	for _, field := range [...]string{"max_output_tokens", "reasoning.effort", "reasoning.summary"} {
		before := ojson.GetBytesNoCopy(source, field)
		if !before.Exists() || before.Type == ojson.Null {
			continue
		}
		after := ojson.GetBytesNoCopy(outbound, field)
		if before.Type == after.Type && before.String() == after.String() {
			continue
		}
		return statusErr{code: http.StatusBadRequest, msg: field + " cannot be forwarded unchanged on this Codex HTTP Responses route"}
	}
	return nil
}
