package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/buildinfo"
)

// recordSpans installs an in-memory tracer provider and the W3C propagator
// as the globals tracing.Init installs, restoring the previous ones after
// the test.
func recordSpans(t *testing.T) *tracetest.InMemoryExporter {
	t.Helper()
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	prevProvider, prevPropagator := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	otel.SetTracerProvider(provider)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		_ = provider.Shutdown(context.Background())
		otel.SetTracerProvider(prevProvider)
		otel.SetTextMapPropagator(prevPropagator)
	})
	return exporter
}

func postMCP(t *testing.T, url, sessionID, traceparent, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url+"/mcp", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sessionID != "" {
		req.Header.Set(mcpserver.HeaderKeySessionID, sessionID)
	}
	if traceparent != "" {
		req.Header.Set("traceparent", traceparent)
	}
	req.Header.Set("Authorization", "Bearer "+testBearer)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return resp
}

// awaitServed waits until the server's handler has returned for the
// request just made: otelhttp ends the request span when it returns, which
// can be after the client has read the response.
func awaitServed(t *testing.T, served <-chan struct{}) {
	t.Helper()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler did not return")
	}
}

func TestToolCallIsTracedAndJoinsTheCallersTrace(t *testing.T) {
	exporter := recordSpans(t)

	svc := bareHost(t)
	mcpSrv := api.NewMCPServer(svc, buildinfo.Info{Version: "test"})
	mcpSrv.AddTool(mcp.NewTool("echo"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("ok"), nil
	})
	srv, err := newServer(Config{Addr: "127.0.0.1:0"}, svc, mcpSrv, staticAuth{}, quiet())
	require.NoError(t, err)
	served := make(chan struct{}, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.Handler().ServeHTTP(w, r)
		served <- struct{}{}
	}))
	defer ts.Close()

	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		resp, err := http.Get(ts.URL + path)
		require.NoError(t, err)
		_ = resp.Body.Close()
		awaitServed(t, served)
	}
	require.Empty(t, exporter.GetSpans(), "the probes and the exposition are not traced")

	init := postMCP(t, ts.URL, "", "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`)
	sessionID := init.Header.Get(mcpserver.HeaderKeySessionID)
	awaitServed(t, served)
	exporter.Reset()

	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	postMCP(t, ts.URL, sessionID, "00-"+traceID+"-00f067aa0ba902b7-01",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)
	awaitServed(t, served)

	byName := map[string]sdktrace.ReadOnlySpan{}
	for _, s := range exporter.GetSpans().Snapshots() {
		require.Equal(t, traceID, s.SpanContext().TraceID().String(), "span %s joins the caller's trace", s.Name())
		byName[s.Name()] = s
	}
	require.Contains(t, byName, "POST /mcp")
	require.Contains(t, byName, "mcp.tools/call")
	require.Contains(t, byName, "tool.echo")

	httpSpan := byName["POST /mcp"]
	require.Equal(t, "00f067aa0ba902b7", httpSpan.Parent().SpanID().String())
	call := byName["mcp.tools/call"]
	require.Equal(t, trace.SpanKindServer, call.SpanKind())
	require.Equal(t, httpSpan.SpanContext().SpanID(), call.Parent().SpanID())
	attrs := map[string]string{}
	for _, kv := range call.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	require.Equal(t, "echo", attrs[api.AttrGenAIToolName])
	require.Equal(t, "echo", attrs["mcp.tool.name"])
	require.Equal(t, "tools/call", attrs["mcp.method"])
	require.Equal(t, call.SpanContext().SpanID(), byName["tool.echo"].Parent().SpanID())
}

func TestSignInCallbackSpanHidesTheCodeAndState(t *testing.T) {
	exporter := recordSpans(t)

	svc := bareHost(t)
	srv, err := newServer(Config{Addr: "127.0.0.1:0"}, svc, api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/oauth/callback?code=one-time-code&state=sealed-state&iss=dex", nil)
	srv.Handler().ServeHTTP(httptest.NewRecorder(), req)

	spans := exporter.GetSpans()
	require.Len(t, spans, 1)
	query := ""
	for _, kv := range spans[0].Attributes {
		if kv.Key == "url.query" {
			query = kv.Value.AsString()
		}
	}
	require.Equal(t, "code=REDACTED&state=REDACTED&iss=dex", query)
}
