// Package logging creates the structured logger shared by every process.
package logging

import (
	"context"
	"io"
	"log/slog"
	"strings"
)

const redacted = "[REDACTED]"

// New returns a JSON logger. Known secret-bearing attributes are redacted at
// the handler boundary as defense in depth; callers must still avoid logging
// credentials or request headers.
//
// The returned logger is wrapped in a ContextHandler so that InfoContext (and
// the other *Context helpers) automatically attach a request_id attribute when
// one is present on the context. When no request_id is present the handler is a
// pure pass-through, so processes that never set one (worker/watcher/etc.)
// behave exactly as before.
func New(output io.Writer, level slog.Level, component, environment string) *slog.Logger {
	base := slog.NewJSONHandler(output, &slog.HandlerOptions{
		Level:       level,
		ReplaceAttr: redactAttr,
	})
	handler := ContextHandler{Handler: base}
	return slog.New(handler).With(
		slog.String("service", "w2c-crypto-pay"),
		slog.String("component", component),
		slog.String("environment", environment),
	)
}

func redactAttr(_ []string, attr slog.Attr) slog.Attr {
	key := strings.ToLower(attr.Key)
	for _, fragment := range []string{
		"password", "secret", "authorization", "cookie", "token",
		"database_url", "dsn", "private_key", "mnemonic", "error",
	} {
		if strings.Contains(key, fragment) {
			return slog.String(attr.Key, redacted)
		}
	}
	return attr
}

// requestIDKey is an unexported context key type so that request-scoped ids
// cannot collide with keys set by other packages.
type requestIDKey struct{}

// ContextWithRequestID returns a copy of ctx carrying the request id so that
// context-aware log calls can attach it automatically.
func ContextWithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestIDFromContext returns the request id stored on ctx, if any.
func RequestIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(requestIDKey{}).(string)
	return id, ok
}

// ContextHandler centralizes the place where request-scoped fields are injected
// without changing call sites. When a request id is present on the context it is
// added to every record; otherwise the handler is a pure pass-through.
type ContextHandler struct {
	slog.Handler
}

func (h ContextHandler) Handle(ctx context.Context, record slog.Record) error {
	if id, ok := RequestIDFromContext(ctx); ok && id != "" {
		record.AddAttrs(slog.String("request_id", id))
	}
	return h.Handler.Handle(ctx, record)
}

// WithAttrs and WithGroup re-wrap the derived handler so that the request_id
// injection survives slog's Logger.With / WithGroup composition. Without these,
// the embedded handler's promoted methods would return a bare handler and drop
// the ContextHandler behaviour.
func (h ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return ContextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h ContextHandler) WithGroup(name string) slog.Handler {
	return ContextHandler{Handler: h.Handler.WithGroup(name)}
}
