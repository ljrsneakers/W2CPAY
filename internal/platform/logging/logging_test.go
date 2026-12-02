package logging

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestNewProducesJSONAndRedactsSecrets(t *testing.T) {
	var output bytes.Buffer
	logger := New(&output, slog.LevelDebug, "api", "test")

	logger.Info("request",
		slog.String("api_secret", "must-not-leak"),
		slog.String("order_id", "order-123"),
		slog.String("error", "postgres://app:db-password@postgres/w2cpay"),
	)

	got := output.String()
	if !strings.Contains(got, `"api_secret":"[REDACTED]"`) {
		t.Fatalf("secret was not redacted: %s", got)
	}
	if strings.Contains(got, "must-not-leak") || strings.Contains(got, "db-password") {
		t.Fatalf("secret leaked: %s", got)
	}
	for _, expected := range []string{`"component":"api"`, `"order_id":"order-123"`} {
		if !strings.Contains(got, expected) {
			t.Errorf("log does not contain %s: %s", expected, got)
		}
	}
}

func TestRequestIDFromContextRoundTrip(t *testing.T) {
	if _, ok := RequestIDFromContext(context.Background()); ok {
		t.Fatal("empty context should not report a request id")
	}
	ctx := ContextWithRequestID(context.Background(), "req_x")
	id, ok := RequestIDFromContext(ctx)
	if !ok || id != "req_x" {
		t.Fatalf("round trip failed: id=%q ok=%v", id, ok)
	}
}

func TestContextHandlerInjectsRequestID(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(ContextHandler{Handler: slog.NewJSONHandler(&output, nil)})

	ctx := ContextWithRequestID(context.Background(), "req_abc123")
	logger.InfoContext(ctx, "hello")

	if got := output.String(); !strings.Contains(got, `"request_id":"req_abc123"`) {
		t.Fatalf("request_id not injected: %s", got)
	}
}

func TestContextHandlerPassthroughWithoutRequestID(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(ContextHandler{Handler: slog.NewJSONHandler(&output, nil)})

	// No request id on the context: worker/watcher-style callers must be
	// completely unaffected, so the key must not appear at all.
	logger.InfoContext(context.Background(), "hello")

	if got := output.String(); strings.Contains(got, "request_id") {
		t.Fatalf("request_id must not appear without a ctx value: %s", got)
	}
}

func TestNewLoggerCarriesRequestIDFromContext(t *testing.T) {
	var output bytes.Buffer
	logger := New(&output, slog.LevelDebug, "api", "test")

	// Proves the ContextHandler survives the internal .With(service,...)
	// composition (WithAttrs re-wraps) and that request_id is not redacted.
	ctx := ContextWithRequestID(context.Background(), "req_wired")
	logger.InfoContext(ctx, "request")

	if got := output.String(); !strings.Contains(got, `"request_id":"req_wired"`) {
		t.Fatalf("New() logger did not carry request_id: %s", got)
	}

	output.Reset()
	logger.Info("request")
	if got := output.String(); strings.Contains(got, "request_id") {
		t.Fatalf("request_id leaked without a ctx value: %s", got)
	}
}
