package metrics

// Handler-level tests for the /metrics endpoint served in isolation.
//
// Isolation rationale: the money-path binary wires /metrics inside the full gin
// router (see internal/metrics.Register, mirroring the health service), which in
// production is stood up alongside the DB pools and config. We deliberately do
// NOT bootstrap any of that here. The exposition is produced entirely by the
// metrics.Registry (Handler -> Gather), so the narrowest faithful way to exercise
// the real endpoint is to build a bare gin.New() router, install the real
// HTTPMiddleware, mount the real Handler via Register, and drive it with
// httptest. This reproduces the exact bytes a scraper would receive without a
// database, network, config, or the paymentintent/finality/money-path packages.
//
// These tests live in the internal `package metrics` (not an external _test
// package) on purpose: assertion (b) must check the Content-Type against the
// REAL value the handler sets, which is the unexported `contentType` constant,
// rather than a hand-copied literal that could silently drift.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// serveMetricsExposition builds an isolated router, drives a few requests through
// the real HTTPMiddleware so the counter / histogram / in-flight families are
// populated, then scrapes GET /metrics through the real Handler. It returns the
// response recorder for the scrape. No DB, no config, no sleeps.
func serveMetricsExposition(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New()
	router.Use(reg.HTTPMiddleware())
	// An application-shaped, parameterized route so the middleware records a
	// real counter + histogram series before we scrape.
	router.GET("/ok/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	reg.Register(router)

	for _, id := range []string{"1", "2", "3"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/ok/"+id, nil)
		router.ServeHTTP(w, req)
	}

	scrape := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	router.ServeHTTP(scrape, req)
	return scrape
}

// TestMetricsHandlerServesExpositionFamilies covers assertions (a), (b) and (c):
// the isolated /metrics handler returns 200, sets the Prometheus text exposition
// Content-Type, and renders the always-present metric families (including the
// exercised request counter and the unlabeled in-flight gauge line).
func TestMetricsHandlerServesExpositionFamilies(t *testing.T) {
	scrape := serveMetricsExposition(t)

	// (a) HTTP 200 from the /metrics handler.
	if scrape.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", scrape.Code)
	}

	// (b) Content-Type is the Prometheus text exposition type. Asserted against
	// the package's own `contentType` constant (the real value the handler sets),
	// then additionally spot-checked for the tokens the format guarantees so the
	// assertion documents intent even if the constant were ever changed.
	ct := scrape.Header().Get("Content-Type")
	if ct != contentType {
		t.Fatalf("Content-Type = %q, want %q", ct, contentType)
	}
	if !strings.HasPrefix(ct, "text/plain") || !strings.Contains(ct, "version=0.0.4") {
		t.Fatalf("Content-Type %q is not the Prometheus text exposition type", ct)
	}

	body := scrape.Body.String()

	// (c) Always-present family markers. These are emitted on every scrape
	// regardless of traffic (the counter/histogram/in-flight/runtime families are
	// installed at construction and the in-flight + runtime gauges always render).
	for _, want := range []string{
		"# TYPE w2cpay_http_requests_total counter",
		"# TYPE w2cpay_http_request_duration_seconds histogram",
		"# TYPE w2cpay_http_requests_in_flight gauge",
		"w2cpay_http_requests_in_flight ", // the unlabeled gauge VALUE line
		"# TYPE go_goroutines gauge",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("exposition missing always-present family marker %q\nfull body:\n%s", want, body)
		}
	}

	// The exercised parameterized route must have produced exactly one collapsed
	// counter series keyed by the template (proving the middleware ran) — and the
	// raw path parameters must NOT have leaked as labels.
	if want := `w2cpay_http_requests_total{method="GET",route="/ok/:id",status="200"} 3`; !strings.Contains(body, want) {
		t.Fatalf("expected exercised-route counter %q in exposition:\n%s", want, body)
	}
	if strings.Contains(body, `route="/ok/1"`) {
		t.Fatalf("raw path parameter leaked into a label:\n%s", body)
	}
}

// TestMetricsHandlerDoesNotLeakSensitiveData covers assertion (d): the rendered
// exposition must contain NONE of a set of fund/PII/secret substrings, proving
// /metrics cannot leak payment data even though it is unauthenticated.
//
// Token justification. Each token names real sensitive material in THIS codebase
// (per the schema + crypto design) that must never surface in a scrape:
//   - "ciphertext" / "checkout_token" / "envelope" — invoices carry a
//     checkout_token_ciphertext plus AES-GCM envelope fields; none belong in a
//     metric name, label, or help text.
//   - "api_key" — merchant.api_keys stores ciphertext/nonce/fingerprint columns.
//   - "private_key" / "mnemonic" — this is a watch-only backend; these are never
//     stored at all, so their appearance would be a code smell as well as a leak.
//   - "password" — auth password_hash material.
//   - "secret" — webhook signing secrets.
//   - "invoice" / "wallet" / "amount" — money-path identifiers/values the metrics
//     package is designed by construction to never label a series with.
//
// All tokens are checked case-insensitively and are verified (by the sibling test
// above and by the package design) to be absent from the legitimate exposition,
// so this is a leak guard, not a flaky match. We deliberately avoid a bare TRON
// "T" address prefix: single-letter tokens collide with ordinary output (e.g.
// "TYPE", "Total") and would be false-positive-prone.
func TestMetricsHandlerDoesNotLeakSensitiveData(t *testing.T) {
	scrape := serveMetricsExposition(t)
	if scrape.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", scrape.Code)
	}

	body := strings.ToLower(scrape.Body.String())
	forbidden := []string{
		"ciphertext",
		"checkout_token",
		"envelope",
		"api_key",
		"private_key",
		"mnemonic",
		"password",
		"secret",
		"invoice",
		"wallet",
		"amount",
	}
	for _, tok := range forbidden {
		if strings.Contains(body, tok) {
			t.Fatalf("SECURITY: /metrics exposition leaked forbidden token %q\nfull body:\n%s", tok, scrape.Body.String())
		}
	}
}
