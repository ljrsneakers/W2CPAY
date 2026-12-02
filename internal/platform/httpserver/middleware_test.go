package httpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
)

func decodeLastLogLine(t *testing.T, raw string) map[string]any {
	t.Helper()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		t.Fatalf("no log line produced")
	}
	lines := strings.Split(trimmed, "\n")
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
		t.Fatalf("log line is not JSON: %v: %q", err, raw)
	}
	return entry
}

// A downstream handler that overwrites X-Request-ID (as paymentintent does with
// its own merchant-visible id) must be the value that lands in the access log.
func TestAccessLogRecordsMerchantVisibleRequestID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	logger := logging.New(&buf, slog.LevelDebug, "api", "test")

	engine := gin.New()
	engine.Use(RequestID(), AccessLog(logger))
	engine.GET("/pay", func(c *gin.Context) {
		c.Header(RequestIDHeader, "req_downstream")
		c.String(http.StatusOK, "ok")
	})

	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pay", nil))

	if got := rec.Header().Get(RequestIDHeader); got != "req_downstream" {
		t.Fatalf("downstream header should win, got %q", got)
	}
	entry := decodeLastLogLine(t, buf.String())
	if entry["request_id"] != "req_downstream" {
		t.Fatalf("access log request_id = %v, want req_downstream", entry["request_id"])
	}
}

// A route that does not overwrite the header logs the server-generated id, which
// equals the id sent back to the client on the response header, and is not
// redacted by the logging package.
func TestAccessLogUsesGeneratedRequestID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	logger := logging.New(&buf, slog.LevelDebug, "api", "test")

	engine := gin.New()
	engine.Use(RequestID(), AccessLog(logger))
	engine.GET("/", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	headerID := rec.Header().Get(RequestIDHeader)
	if !strings.HasPrefix(headerID, "req_") {
		t.Fatalf("generated id has no req_ prefix: %q", headerID)
	}
	entry := decodeLastLogLine(t, buf.String())
	if entry["request_id"] != headerID {
		t.Fatalf("access log request_id = %v, want %q", entry["request_id"], headerID)
	}
	if entry["request_id"] == "[REDACTED]" {
		t.Fatalf("request_id must not be redacted")
	}
}

// The request id is always generated server-side; an inbound X-Request-ID must
// never be trusted at the payment boundary.
func TestRequestIDIgnoresInboundHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	logger := logging.New(&buf, slog.LevelDebug, "api", "test")

	engine := gin.New()
	engine.Use(RequestID(), AccessLog(logger))
	engine.GET("/", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(RequestIDHeader, "req_client_forged")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	headerID := rec.Header().Get(RequestIDHeader)
	if headerID == "req_client_forged" {
		t.Fatalf("inbound request id must not be trusted")
	}
	if !strings.HasPrefix(headerID, "req_") {
		t.Fatalf("generated id has no req_ prefix: %q", headerID)
	}
	entry := decodeLastLogLine(t, buf.String())
	if entry["request_id"] == "req_client_forged" {
		t.Fatalf("access log recorded a forged inbound id")
	}
}

// The request context carries the id so context-aware logging picks it up.
func TestRequestIDPopulatesRequestContext(t *testing.T) {
	gin.SetMode(gin.TestMode)

	engine := gin.New()
	engine.Use(RequestID())
	var (
		ctxID  string
		ctxOK  bool
		ginID  any
		ginHad bool
	)
	engine.GET("/", func(c *gin.Context) {
		ctxID, ctxOK = logging.RequestIDFromContext(c.Request.Context())
		ginID, ginHad = c.Get(requestIDGinKey)
		c.String(http.StatusOK, "ok")
	})

	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if !ctxOK || !strings.HasPrefix(ctxID, "req_") {
		t.Fatalf("request context missing request id: %q ok=%v", ctxID, ctxOK)
	}
	if !ginHad || ginID != rec.Header().Get(RequestIDHeader) {
		t.Fatalf("gin ctx id %v mismatches header %q", ginID, rec.Header().Get(RequestIDHeader))
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// The crypto/rand failure branch must never panic, never return an empty id, and
// still be unique. Entropy is injected via the unexported newRequestID helper so
// the public RequestID() signature stays clean.
func TestNewRequestIDFallbackIsSafeAndUnique(t *testing.T) {
	id1 := newRequestID(failingReader{})
	id2 := newRequestID(failingReader{})
	for _, id := range []string{id1, id2} {
		if id == "" || !strings.HasPrefix(id, "req_") {
			t.Fatalf("fallback id invalid: %q", id)
		}
	}
	if id1 == id2 {
		t.Fatalf("fallback ids must be unique: %q == %q", id1, id2)
	}
}

func TestNewRequestIDUsesEntropy(t *testing.T) {
	id := newRequestID(bytes.NewReader(make([]byte, 16)))
	if id != "req_00000000000000000000000000000000" {
		t.Fatalf("unexpected id from zero entropy: %q", id)
	}
}

// A panicking handler must still produce an access log line (with the final 500
// status), and both the panic log and the access log must carry the same request
// id, so a 500 is observable and correlatable. This mirrors the cmd/api chain
// order where AccessLog sits OUTSIDE Recovery and RequestID runs before Recovery.
func TestRecoveryAndAccessLogObservePanicWithRequestID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	logger := logging.New(&buf, slog.LevelDebug, "api", "test")

	engine := gin.New()
	engine.Use(AccessLog(logger), RequestID(), Recovery(logger))
	engine.GET("/boom", func(c *gin.Context) {
		panic("kaboom")
	})

	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a panic must yield 500, got %d", rec.Code)
	}
	headerID := rec.Header().Get(RequestIDHeader)
	if !strings.HasPrefix(headerID, "req_") {
		t.Fatalf("missing request id header on a panicked request: %q", headerID)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want exactly 2 log lines (panic + access), got %d:\n%s", len(lines), buf.String())
	}
	var panicLog, accessLog map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &panicLog); err != nil {
		t.Fatalf("panic log line is not JSON: %v: %q", err, lines[0])
	}
	if err := json.Unmarshal([]byte(lines[1]), &accessLog); err != nil {
		t.Fatalf("access log line is not JSON: %v: %q", err, lines[1])
	}
	if panicLog["msg"] != "http panic recovered" {
		t.Fatalf("first line should be the panic log, got msg=%v", panicLog["msg"])
	}
	if panicLog["request_id"] != headerID {
		t.Fatalf("panic log request_id = %v, want %q", panicLog["request_id"], headerID)
	}
	if accessLog["msg"] != "http request" {
		t.Fatalf("second line should be the access log, got msg=%v", accessLog["msg"])
	}
	if accessLog["request_id"] != headerID {
		t.Fatalf("access log request_id = %v, want %q", accessLog["request_id"], headerID)
	}
	if status, ok := accessLog["status"].(float64); !ok || int(status) != http.StatusInternalServerError {
		t.Fatalf("access log status = %v, want 500 for a panicked request", accessLog["status"])
	}
}
