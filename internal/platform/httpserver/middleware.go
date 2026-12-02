// Package httpserver contains transport-only HTTP infrastructure.
package httpserver

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
)

// RequestIDHeader is the response header carrying the server-generated request
// id. It intentionally matches paymentintent.RequestIDHeaderName by value; the
// packages are kept decoupled (no import) to preserve the transport layering.
const RequestIDHeader = "X-Request-ID"

// requestIDGinKey is the gin context key under which RequestID stores the id.
const requestIDGinKey = "request_id"

const requestIDPrefix = "req_"

// requestIDFallbackCounter guarantees uniqueness of the fallback id even if two
// requests reach the crypto/rand failure branch within the same nanosecond.
var requestIDFallbackCounter atomic.Uint64

// RequestID generates a server-side request id for every request. The id is
// always generated locally and never read from an inbound header: this is a
// payment boundary, so trusting a client-supplied X-Request-ID would let a
// caller forge or collide log correlation ids.
//
// The id is exposed three ways: on the gin context (c.Set), on the request
// context (so context-aware logging picks it up automatically), and on the
// response header. paymentintent routes subsequently overwrite the response
// header with their own id, which is the merchant-visible id; AccessLog reads
// the header after the handler so it records exactly that value.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := newRequestID(rand.Reader)
		c.Set(requestIDGinKey, id)
		c.Request = c.Request.WithContext(
			logging.ContextWithRequestID(c.Request.Context(), id),
		)
		c.Header(RequestIDHeader, id)
		c.Next()
	}
}

// newRequestID returns "req_" + hex(16 random bytes). If the entropy source
// fails it never panics and never returns an empty string; it falls back to a
// monotonic nanosecond clock plus counter, which is still unique.
func newRequestID(entropy io.Reader) string {
	var buf [16]byte
	if _, err := io.ReadFull(entropy, buf[:]); err == nil {
		return requestIDPrefix + hex.EncodeToString(buf[:])
	}
	n := requestIDFallbackCounter.Add(1)
	return requestIDPrefix + "f" +
		strconv.FormatInt(time.Now().UnixNano(), 16) +
		strconv.FormatUint(n, 16)
}

// requestIDForLog returns the id to attach to a log line for c. It prefers the
// response header so it records the merchant-visible id (including the value
// paymentintent routes overwrite it with), falling back to the id RequestID
// stored on the gin context. Sharing it between AccessLog and Recovery keeps the
// access log and the panic log for the same request correlatable by one id.
func requestIDForLog(c *gin.Context) string {
	if id := c.Writer.Header().Get(RequestIDHeader); id != "" {
		return id
	}
	if value, ok := c.Get(requestIDGinKey); ok {
		if stringValue, valueOK := value.(string); valueOK {
			return stringValue
		}
	}
	return ""
}

func AccessLog(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()
		c.Next()
		// Installed outside Recovery (see cmd/api wiring) so this line is still
		// emitted, with the final recovered status, for requests whose handler
		// panicked — not only for requests that returned normally.
		logger.Info("http request",
			slog.String("channel", "api"),
			slog.String("request_id", requestIDForLog(c)),
			slog.String("method", c.Request.Method),
			slog.String("path", c.FullPath()),
			slog.Int("status", c.Writer.Status()),
			slog.Int64("duration_ms", time.Since(started).Milliseconds()),
		)
	}
}

func Recovery(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if recovered := recover(); recovered != nil {
				logger.Error("http panic recovered",
					slog.String("channel", "application"),
					slog.String("request_id", requestIDForLog(c)),
					slog.String("stack", string(debug.Stack())),
				)
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"error": gin.H{
						"code":    "INTERNAL_ERROR",
						"message": "internal server error",
					},
				})
			}
		}()
		c.Next()
	}
}
