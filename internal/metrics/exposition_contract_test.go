package metrics

// Recording-rule metric contract test.
//
// The Prometheus recording rules in deploy/observability/w2cpay-recording.rules.yml
// (and the sibling alert rules) are coupled to the EXACT metric family names and
// LABELS this package emits in its exposition. Those rules are only evaluated far
// downstream — when a real Prometheus scrapes /metrics and runs the rule group —
// so a refactor of metrics.go that dropped the `status` label, renamed a family,
// or stopped emitting the `le`/`pool`/`route` labels would compile, pass the
// existing unit tests, and only break in production when the p95/error-ratio/
// saturation rules silently produce nothing.
//
// This test left-shifts that break into CI. It stands up the real HTTPMiddleware
// + Handler in isolation (bare gin + httptest, mirroring metrics_leakguard_test.go
// — no DB, config, or money-path packages), drives one 200 and one 4xx request so
// the counter/histogram populate, registers a fake pool stat source through the
// package's own exported RegisterPoolStats API, scrapes /metrics, and asserts the
// specific label contract each recording rule depends on. Failure messages name
// the rule that would break.
//
// Its purpose is complementary to metrics_leakguard_test.go: that test proves the
// exposition does NOT contain sensitive tokens; this test proves it DOES contain
// the label surface the rules require. It deliberately does not repeat the leak
// assertions.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// serveContractExposition builds an isolated router with the real middleware and
// handler, drives one HTTP 200 and one HTTP 404 through it so both the request
// counter and the latency histogram are populated with a status/route surface,
// registers a fake pgxpool stat source via the exported RegisterPoolStats API
// (no pgx import, no live pool), then scrapes GET /metrics and returns the body.
func serveContractExposition(t *testing.T) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New()
	router.Use(reg.HTTPMiddleware())

	// Two parameterized, application-shaped routes so the recorded route= label is
	// a real matched template (not the "unmatched" bucket): one returns 200, one
	// returns 404, giving the status label both a 2xx and a 4xx value — exactly the
	// surface the status=~"4.."/"5.." error-ratio rules key on.
	router.GET("/ok/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	router.GET("/missing/:id", func(c *gin.Context) { c.Status(http.StatusNotFound) })
	reg.Register(router)

	// Assertion 4 injection: RegisterPoolStats + the plain PoolStatSource/PoolStat
	// structs are the package's exported, pgx-decoupled seam (metrics.go:89-145).
	// A non-nil Read callback returning a hand-built PoolStat is all the render
	// path needs, so no *pgxpool.Pool is constructed and pgx is never imported.
	reg.RegisterPoolStats(PoolStatSource{
		Name: "main",
		Read: func() PoolStat {
			return PoolStat{
				AcquiredConns:        3,
				MaxConns:             10,
				EmptyAcquireCount:    1,
				CanceledAcquireCount: 0,
			}
		},
	})

	for _, path := range []string{"/ok/1", "/missing/9"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		router.ServeHTTP(w, req)
	}

	scrape := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	router.ServeHTTP(scrape, req)
	if scrape.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", scrape.Code)
	}
	return scrape.Body.String()
}

// linesWithPrefix returns the exposition lines that begin with prefix. Prefix
// (not substring) matching is load-bearing for the in-flight sample check: the
// "# HELP"/"# TYPE" header lines contain the metric name as a substring, so only
// a line that STARTS with the bare metric name is the actual sample.
func linesWithPrefix(body, prefix string) []string {
	var out []string
	for _, ln := range strings.Split(body, "\n") {
		if strings.HasPrefix(ln, prefix) {
			out = append(out, ln)
		}
	}
	return out
}

func TestExpositionSatisfiesRecordingRuleContract(t *testing.T) {
	body := serveContractExposition(t)

	// -- Contract 1: request counter carries status= and route= labels ----------
	// Consumed by job:w2cpay_http_requests:rate5m (sum by (route)) and
	// job:w2cpay_http_requests_5xx:ratio5m (status=~"5.." over sum by (route)),
	// plus the 4xx variant. Dropping/renaming the status or route label silently
	// zeroes those rules.
	counterLines := linesWithPrefix(body, "w2cpay_http_requests_total{")
	if len(counterLines) == 0 {
		t.Fatalf("contract broken: no w2cpay_http_requests_total{...} series in exposition; "+
			"job:w2cpay_http_requests:rate5m and the error-ratio rules have nothing to match.\nfull body:\n%s", body)
	}
	var have200, have404, counterHasRoute bool
	for _, ln := range counterLines {
		if strings.Contains(ln, `status="200"`) {
			have200 = true
		}
		if strings.Contains(ln, `status="404"`) {
			have404 = true
		}
		if strings.Contains(ln, "route=") {
			counterHasRoute = true
		}
	}
	if !have200 {
		t.Fatalf("contract broken: no w2cpay_http_requests_total line carries status=\"200\"; "+
			"the numeric status label is required by the status=~\"5..\" error-ratio recording rule.\ncounter lines:\n%s",
			strings.Join(counterLines, "\n"))
	}
	if !have404 {
		t.Fatalf("contract broken: no w2cpay_http_requests_total line carries status=\"404\"; "+
			"the status=~\"4..\"/\"5..\" recording rules rely on the numeric status code appearing as the status label.\ncounter lines:\n%s",
			strings.Join(counterLines, "\n"))
	}
	if !counterHasRoute {
		t.Fatalf("contract broken: no route= label on w2cpay_http_requests_total; "+
			"job:w2cpay_http_requests:rate5m groups sum by (route).\ncounter lines:\n%s",
			strings.Join(counterLines, "\n"))
	}

	// -- Contract 2: duration histogram exposes route= + le= and _sum/_count ----
	// Consumed by job:w2cpay_http_request_duration_seconds:p50/p95/p99, which do
	// histogram_quantile(..., sum by (route, le) (rate(..._bucket[5m]))). That
	// grouping needs BOTH labels on the same _bucket series; the quantile math
	// also needs the +Inf bucket, which equals _count.
	bucketLines := linesWithPrefix(body, "w2cpay_http_request_duration_seconds_bucket{")
	if len(bucketLines) == 0 {
		t.Fatalf("contract broken: no w2cpay_http_request_duration_seconds_bucket series; "+
			"the p50/p95/p99 recording rules have no buckets to run histogram_quantile over.\nfull body:\n%s", body)
	}
	var bucketHasRouteAndLE bool
	for _, ln := range bucketLines {
		if strings.Contains(ln, "route=") && strings.Contains(ln, "le=") {
			bucketHasRouteAndLE = true
			break
		}
	}
	if !bucketHasRouteAndLE {
		t.Fatalf("contract broken: no w2cpay_http_request_duration_seconds_bucket series carries BOTH route= and le=; "+
			"the p50/p95/p99 rules do sum by (route, le) and cannot group without both.\nbucket lines:\n%s",
			strings.Join(bucketLines, "\n"))
	}
	for _, companion := range []string{
		"w2cpay_http_request_duration_seconds_sum{",
		"w2cpay_http_request_duration_seconds_count{",
	} {
		if !strings.Contains(body, companion) {
			t.Fatalf("contract broken: histogram companion series %q missing; "+
				"histogram_quantile's implicit +Inf bucket is derived from _count.\nfull body:\n%s", companion, body)
		}
	}

	// -- Contract 3: in-flight gauge TYPE header + sample line ------------------
	// Consumed by the in-flight saturation alert, which reads the gauge value. The
	// gauge is unlabeled, so its sample line is "w2cpay_http_requests_in_flight <n>".
	if !strings.Contains(body, "# TYPE w2cpay_http_requests_in_flight gauge") {
		t.Fatalf("contract broken: missing '# TYPE w2cpay_http_requests_in_flight gauge'; "+
			"the in-flight saturation alert reads this gauge family.\nfull body:\n%s", body)
	}
	if len(linesWithPrefix(body, "w2cpay_http_requests_in_flight ")) == 0 {
		t.Fatalf("contract broken: no w2cpay_http_requests_in_flight sample line (only the HELP/TYPE headers); "+
			"the in-flight alert would have no value to evaluate.\nfull body:\n%s", body)
	}

	// -- Contract 4 (implemented): pgxpool families carry a pool= label ---------
	// Consumed by job:w2cpay_pgxpool_saturation:ratio (acquired/max) and
	// job:w2cpay_pgxpool_empty_acquire:rate5m, plus the canceled-acquire alert.
	// Injected above via the exported RegisterPoolStats seam with pool name "main",
	// so no live pgxpool.Pool is needed to exercise the render path.
	t.Log("assertion 4 IMPLEMENTED: fake pool source injected via exported RegisterPoolStats/PoolStatSource/PoolStat (no pgx import, no live pool)")
	for _, family := range []string{
		"w2cpay_pgxpool_acquired_connections",     // saturation ratio numerator
		"w2cpay_pgxpool_max_connections",          // saturation ratio denominator
		"w2cpay_pgxpool_empty_acquire_count_total", // empty-acquire rate rule
		"w2cpay_pgxpool_canceled_acquire_count_total",
	} {
		want := family + `{pool="main"}`
		if !strings.Contains(body, want) {
			t.Fatalf("contract broken: pgxpool family %q missing with a pool= label; "+
				"the pgxpool saturation/empty-acquire recording rules consume this series.\nfull body:\n%s", want, body)
		}
	}
}
