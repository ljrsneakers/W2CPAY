package metrics

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestGatherIncludesRuntimeAndHTTPMetadata(t *testing.T) {
	out := New().Gather()
	for _, want := range []string{
		"# HELP w2cpay_http_requests_total ",
		"# TYPE w2cpay_http_requests_total counter",
		"# TYPE go_info gauge",
		`go_info{version="`,
		"# TYPE go_goroutines gauge",
		"go_goroutines ",
		"# TYPE go_memstats_alloc_bytes gauge",
		"# TYPE go_memstats_heap_inuse_bytes gauge",
		"# TYPE go_memstats_sys_bytes gauge",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestHTTPMiddlewareCountsByRouteTemplate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New()
	router.Use(reg.HTTPMiddleware())
	router.GET("/ok/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	reg.Register(router)

	// Three requests to the same route template but with different path
	// parameters must collapse into one series keyed by the template, proving
	// the cardinality ban: the high-cardinality id never becomes a label.
	for _, id := range []string{"1", "2", "3"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/ok/"+id, nil)
		router.ServeHTTP(w, req)
	}

	out := reg.Gather()
	want := `w2cpay_http_requests_total{method="GET",route="/ok/:id",status="200"} 3`
	if !strings.Contains(out, want) {
		t.Fatalf("expected %q in exposition:\n%s", want, out)
	}
	if strings.Contains(out, `route="/ok/1"`) {
		t.Fatalf("raw path parameter leaked into a label; exposition:\n%s", out)
	}
}

func TestHTTPMiddlewareBucketsUnmatchedRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New()
	router.Use(reg.HTTPMiddleware())
	router.GET("/ok", func(c *gin.Context) { c.Status(http.StatusOK) })

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
	router.ServeHTTP(w, req)

	out := reg.Gather()
	want := `w2cpay_http_requests_total{method="GET",route="unmatched",status="404"} 1`
	if !strings.Contains(out, want) {
		t.Fatalf("expected %q in exposition:\n%s", want, out)
	}
}

func TestHTTPMiddlewareBoundsMethodCardinality(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New()
	router.Use(reg.HTTPMiddleware())
	router.GET("/ok", func(c *gin.Context) { c.Status(http.StatusOK) })

	// A request method is an attacker-controlled RFC 7230 token, not just a
	// known verb. Many distinct bogus methods must NOT each mint a series; they
	// all collapse to method="other" so the label set stays bounded and cannot
	// be used to drive the series map to OOM from an unauthenticated caller.
	bogus := []string{"REDTEAM0", "REDTEAM1", "REDTEAM2", "frobnicate"}
	for _, m := range bogus {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(m, "/nope", nil)
		router.ServeHTTP(w, req)
	}

	out := reg.Gather()
	want := `w2cpay_http_requests_total{method="other",route="unmatched",status="404"} 4`
	if !strings.Contains(out, want) {
		t.Fatalf("bogus methods must collapse to method=\"other\"; expected %q in:\n%s", want, out)
	}
	for _, m := range bogus {
		if strings.Contains(out, `method="`+m+`"`) {
			t.Fatalf("attacker-controlled method %q leaked into a label; exposition:\n%s", m, out)
		}
	}
}

func TestNormalizeMethodKeepsKnownVerbsClampsRest(t *testing.T) {
	for _, m := range []string{
		http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodConnect,
		http.MethodOptions, http.MethodTrace,
	} {
		if got := normalizeMethod(m); got != m {
			t.Errorf("normalizeMethod(%q) = %q, want %q (known verbs must be preserved)", m, got, m)
		}
	}
	for _, m := range []string{"", "get", "FOOBAR", "gEt", "PROPFIND"} {
		if got := normalizeMethod(m); got != "other" {
			t.Errorf("normalizeMethod(%q) = %q, want \"other\"", m, got)
		}
	}
}

func TestMetricsEndpointServesExposition(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New()
	reg.Register(router)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != contentType {
		t.Fatalf("Content-Type = %q, want %q", ct, contentType)
	}
	if !strings.Contains(w.Body.String(), "# TYPE go_goroutines gauge") {
		t.Fatalf("body missing runtime metrics:\n%s", w.Body.String())
	}
}

func TestIncArgMismatchIsNoop(t *testing.T) {
	reg := New()
	reg.httpRequests.Inc("GET")                     // too few
	reg.httpRequests.Inc("GET", "/x", "200", "extra") // too many
	if got := reg.Gather(); strings.Contains(got, `w2cpay_http_requests_total{`) {
		t.Fatalf("mismatched Inc must not create a series:\n%s", got)
	}
}

func TestLabelValueEscaping(t *testing.T) {
	in := "a" + `"` + "b" + `\` + "c" + "\n"
	want := "a" + `\"` + "b" + `\\` + "c" + `\n`
	if got := labelEscaper.Replace(in); got != want {
		t.Fatalf("labelEscaper.Replace(%q) = %q, want %q", in, got, want)
	}
}

func TestConcurrentIncIsRaceFree(t *testing.T) {
	reg := New()
	const n = 200
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			reg.httpRequests.Inc("GET", "/x", "200")
		}()
	}
	wg.Wait()

	want := `w2cpay_http_requests_total{method="GET",route="/x",status="200"} ` + strconv.Itoa(n)
	if got := reg.Gather(); !strings.Contains(got, want) {
		t.Fatalf("expected %q in exposition:\n%s", want, got)
	}
}

func TestGatherRendersRegisteredPoolStats(t *testing.T) {
	reg := New()
	// Register out of sorted order (readonly before main) to prove the render is
	// sorted by pool name, not by registration order.
	reg.RegisterPoolStats(
		PoolStatSource{Name: "readonly", Read: func() PoolStat {
			return PoolStat{
				AcquiredConns: 4, IdleConns: 6, TotalConns: 11, MaxConns: 12,
				ConstructingConns: 2, AcquireCount: 200, EmptyAcquireCount: 9,
				CanceledAcquireCount: 3,
			}
		}},
		PoolStatSource{Name: "main", Read: func() PoolStat {
			return PoolStat{
				AcquiredConns: 3, IdleConns: 5, TotalConns: 8, MaxConns: 10,
				ConstructingConns: 1, AcquireCount: 100, EmptyAcquireCount: 7,
				CanceledAcquireCount: 2,
			}
		}},
	)

	out := reg.Gather()

	// Each metric name must carry exactly one HELP and one TYPE header even though
	// two pools share it; otherwise the exposition is invalid.
	for _, name := range []string{
		"w2cpay_pgxpool_acquired_connections",
		"w2cpay_pgxpool_idle_connections",
		"w2cpay_pgxpool_total_connections",
		"w2cpay_pgxpool_max_connections",
		"w2cpay_pgxpool_constructing_connections",
		"w2cpay_pgxpool_acquire_count_total",
		"w2cpay_pgxpool_empty_acquire_count_total",
		"w2cpay_pgxpool_canceled_acquire_count_total",
	} {
		if got := strings.Count(out, "# HELP "+name+" "); got != 1 {
			t.Errorf("metric %q has %d HELP lines, want 1\n%s", name, got, out)
		}
		if got := strings.Count(out, "# TYPE "+name+" "); got != 1 {
			t.Errorf("metric %q has %d TYPE lines, want 1\n%s", name, got, out)
		}
	}

	// Gauges are typed gauge, cumulative acquire counters are typed counter.
	for _, want := range []string{
		"# TYPE w2cpay_pgxpool_acquired_connections gauge",
		"# TYPE w2cpay_pgxpool_max_connections gauge",
		"# TYPE w2cpay_pgxpool_acquire_count_total counter",
		"# TYPE w2cpay_pgxpool_empty_acquire_count_total counter",
		"# TYPE w2cpay_pgxpool_canceled_acquire_count_total counter",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition missing %q\n%s", want, out)
		}
	}

	// Every per-pool value line must be present and correct.
	for _, want := range []string{
		`w2cpay_pgxpool_acquired_connections{pool="main"} 3`,
		`w2cpay_pgxpool_acquired_connections{pool="readonly"} 4`,
		`w2cpay_pgxpool_idle_connections{pool="main"} 5`,
		`w2cpay_pgxpool_idle_connections{pool="readonly"} 6`,
		`w2cpay_pgxpool_total_connections{pool="main"} 8`,
		`w2cpay_pgxpool_total_connections{pool="readonly"} 11`,
		`w2cpay_pgxpool_max_connections{pool="main"} 10`,
		`w2cpay_pgxpool_max_connections{pool="readonly"} 12`,
		`w2cpay_pgxpool_constructing_connections{pool="main"} 1`,
		`w2cpay_pgxpool_constructing_connections{pool="readonly"} 2`,
		`w2cpay_pgxpool_acquire_count_total{pool="main"} 100`,
		`w2cpay_pgxpool_acquire_count_total{pool="readonly"} 200`,
		`w2cpay_pgxpool_empty_acquire_count_total{pool="main"} 7`,
		`w2cpay_pgxpool_empty_acquire_count_total{pool="readonly"} 9`,
		`w2cpay_pgxpool_canceled_acquire_count_total{pool="main"} 2`,
		`w2cpay_pgxpool_canceled_acquire_count_total{pool="readonly"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition missing %q\n%s", want, out)
		}
	}

	// Within a family the pools must be sorted (main before readonly).
	mainIdx := strings.Index(out, `w2cpay_pgxpool_acquired_connections{pool="main"}`)
	roIdx := strings.Index(out, `w2cpay_pgxpool_acquired_connections{pool="readonly"}`)
	if mainIdx < 0 || roIdx < 0 || mainIdx > roIdx {
		t.Errorf("pool lines must be sorted by name (main before readonly); mainIdx=%d roIdx=%d\n%s", mainIdx, roIdx, out)
	}
}

func TestGatherOmitsPoolMetricsWhenNoneRegistered(t *testing.T) {
	// With no sources registered the exposition must be byte-for-byte free of any
	// pool output — not even a HELP/TYPE — so wiring pool stats is a pure add-on
	// with zero effect on the existing exposition when unused.
	out := New().Gather()
	if strings.Contains(out, "pgxpool") {
		t.Fatalf("unregistered pool metrics must produce no output; found pgxpool in:\n%s", out)
	}
}

func TestPoolStatSourceWithNilReadIsIgnored(t *testing.T) {
	reg := New()
	reg.RegisterPoolStats(PoolStatSource{Name: "main", Read: nil})
	out := reg.Gather()
	if strings.Contains(out, "pgxpool") {
		t.Fatalf("a nil Read source must be skipped, producing no output; got:\n%s", out)
	}
}

func TestPoolLabelValueIsEscaped(t *testing.T) {
	// Real wiring only ever uses main/auth/readonly, but the pool label value must
	// still travel through labelEscaper so a hostile or malformed name can never
	// break out of the label and corrupt the exposition.
	name := "a" + `"` + "b" + `\` + "c" + "\n"
	escaped := "a" + `\"` + "b" + `\\` + "c" + `\n`
	reg := New()
	reg.RegisterPoolStats(PoolStatSource{Name: name, Read: func() PoolStat {
		return PoolStat{AcquiredConns: 1}
	}})

	out := reg.Gather()
	want := `w2cpay_pgxpool_acquired_connections{pool="` + escaped + `"} 1`
	if !strings.Contains(out, want) {
		t.Fatalf("expected escaped pool label line %q in:\n%s", want, out)
	}
	// The raw newline must not appear inside the rendered label.
	if strings.Contains(out, `pool="a"b`) {
		t.Fatalf("pool label value was not escaped; exposition:\n%s", out)
	}
}

func TestGatherRendersInFlightGaugeAtZero(t *testing.T) {
	out := New().Gather()
	if !strings.Contains(out, "# TYPE w2cpay_http_requests_in_flight gauge") {
		t.Fatalf("missing in-flight gauge TYPE line:\n%s", out)
	}
	// The gauge must always be emitted, even at zero, like the runtime gauges.
	if !strings.Contains(out, "w2cpay_http_requests_in_flight 0") {
		t.Fatalf("in-flight gauge should render 0 with no active requests:\n%s", out)
	}
}

func TestHTTPMiddlewareTracksInFlight(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New()
	router.Use(reg.HTTPMiddleware())

	during := make(chan int64, 1)
	router.GET("/slow", func(c *gin.Context) {
		// Observed from inside the handler, the request itself must be counted.
		during <- reg.inFlight.Load()
		c.Status(http.StatusOK)
	})

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/slow", nil))

	if got := <-during; got != 1 {
		t.Fatalf("in-flight during request = %d, want 1", got)
	}
	if got := reg.inFlight.Load(); got != 0 {
		t.Fatalf("in-flight after request = %d, want 0", got)
	}
	if out := reg.Gather(); !strings.Contains(out, "w2cpay_http_requests_in_flight 0") {
		t.Fatalf("gauge must return to 0 after the request:\n%s", out)
	}
}

func TestHTTPMiddlewareInFlightDecrementsOnPanic(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New() // no gin recovery: the panic propagates out of ServeHTTP
	router.Use(reg.HTTPMiddleware())
	router.GET("/boom", func(c *gin.Context) { panic("kaboom") })

	func() {
		defer func() { _ = recover() }()
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/boom", nil))
	}()

	// The defer in HTTPMiddleware must have decremented the gauge despite the panic.
	if got := reg.inFlight.Load(); got != 0 {
		t.Fatalf("in-flight after a panicked request = %d, want 0 (defer must decrement)", got)
	}
}

func TestGatherRendersDurationHistogramMetadata(t *testing.T) {
	out := New().Gather()
	// With no observations the histogram still emits exactly one HELP and one TYPE
	// header (like the request counter), and no sample lines.
	if got := strings.Count(out, "# HELP w2cpay_http_request_duration_seconds "); got != 1 {
		t.Errorf("duration histogram HELP lines = %d, want 1\n%s", got, out)
	}
	if !strings.Contains(out, "# TYPE w2cpay_http_request_duration_seconds histogram") {
		t.Errorf("missing histogram TYPE line:\n%s", out)
	}
	if strings.Contains(out, "w2cpay_http_request_duration_seconds_bucket{") {
		t.Errorf("no observations must produce no bucket samples:\n%s", out)
	}
}

func TestHistogramRendersCumulativeBucketsSumCount(t *testing.T) {
	reg := New()
	// 0.125 falls in the le="0.25" bucket, 0.5 in le="0.5", 2.0 in le="2.5".
	// All three values are exactly representable so the sum renders as "2.625".
	for _, v := range []float64{0.125, 0.5, 2.0} {
		reg.httpDuration.Observe(v, "/x")
	}
	out := reg.Gather()

	// Cumulative "le" counts must be monotonic and land where the values fell.
	for _, want := range []string{
		`w2cpay_http_request_duration_seconds_bucket{route="/x",le="0.1"} 0`,
		`w2cpay_http_request_duration_seconds_bucket{route="/x",le="0.25"} 1`,
		`w2cpay_http_request_duration_seconds_bucket{route="/x",le="0.5"} 2`,
		`w2cpay_http_request_duration_seconds_bucket{route="/x",le="1"} 2`,
		`w2cpay_http_request_duration_seconds_bucket{route="/x",le="2.5"} 3`,
		`w2cpay_http_request_duration_seconds_bucket{route="/x",le="5"} 3`,
		`w2cpay_http_request_duration_seconds_bucket{route="/x",le="+Inf"} 3`,
		`w2cpay_http_request_duration_seconds_sum{route="/x"} 2.625`,
		`w2cpay_http_request_duration_seconds_count{route="/x"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition missing %q\n%s", want, out)
		}
	}
	// Exactly one HELP/TYPE even though many samples share the metric name.
	if got := strings.Count(out, "# TYPE w2cpay_http_request_duration_seconds histogram"); got != 1 {
		t.Errorf("histogram TYPE lines = %d, want 1\n%s", got, out)
	}
}

func TestHistogramOverflowCountsOnlyInInf(t *testing.T) {
	reg := New()
	// A value larger than the last finite bucket lands in none of the finite
	// buckets; it is visible only in the implicit +Inf bucket and the count.
	reg.httpDuration.Observe(42.0, "/big")
	out := reg.Gather()
	for _, want := range []string{
		`w2cpay_http_request_duration_seconds_bucket{route="/big",le="10"} 0`,
		`w2cpay_http_request_duration_seconds_bucket{route="/big",le="+Inf"} 1`,
		`w2cpay_http_request_duration_seconds_sum{route="/big"} 42`,
		`w2cpay_http_request_duration_seconds_count{route="/big"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition missing %q\n%s", want, out)
		}
	}
}

func TestHTTPMiddlewareRecordsDurationByRouteOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := New()
	router := gin.New()
	router.Use(reg.HTTPMiddleware())
	router.GET("/ok/:id", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, id := range []string{"1", "2"} {
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ok/"+id, nil))
	}

	out := reg.Gather()
	// Both requests collapse into one route-keyed series with count 2.
	for _, want := range []string{
		`w2cpay_http_request_duration_seconds_count{route="/ok/:id"} 2`,
		`w2cpay_http_request_duration_seconds_bucket{route="/ok/:id",le="+Inf"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition missing %q\n%s", want, out)
		}
	}
	// The histogram is keyed by route ALONE: method and status must never appear
	// on any duration series (they stay on the request counter). This is the
	// cardinality guarantee, checked line by line.
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "w2cpay_http_request_duration_seconds") {
			continue
		}
		if strings.Contains(line, "method=") || strings.Contains(line, "status=") {
			t.Errorf("duration series must not carry method/status: %q", line)
		}
	}
	// The raw path parameter must never become a label.
	if strings.Contains(out, `route="/ok/1"`) {
		t.Errorf("raw path parameter leaked into a duration label:\n%s", out)
	}
}

func TestHistogramObserveArgMismatchIsNoop(t *testing.T) {
	reg := New()
	reg.httpDuration.Observe(0.1)               // too few (0 values, want 1)
	reg.httpDuration.Observe(0.1, "/x", "extra") // too many
	if got := reg.Gather(); strings.Contains(got, "w2cpay_http_request_duration_seconds_bucket{") {
		t.Fatalf("mismatched Observe must not create a series:\n%s", got)
	}
}

func TestConcurrentObserveIsRaceFree(t *testing.T) {
	reg := New()
	const n = 200
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			reg.httpDuration.Observe(0.1, "/x") // 0.1 lands exactly in le="0.1"
		}()
	}
	wg.Wait()

	out := reg.Gather()
	for _, want := range []string{
		`w2cpay_http_request_duration_seconds_count{route="/x"} ` + strconv.Itoa(n),
		`w2cpay_http_request_duration_seconds_bucket{route="/x",le="0.1"} ` + strconv.Itoa(n),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in exposition:\n%s", want, out)
		}
	}
}

func TestConcurrentRegisterPoolStatsAndGatherIsRaceFree(t *testing.T) {
	reg := New()
	const n = 100
	var wg sync.WaitGroup
	wg.Add(2 * n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			reg.RegisterPoolStats(PoolStatSource{Name: "main", Read: func() PoolStat {
				return PoolStat{AcquiredConns: 1, AcquireCount: 1}
			}})
		}()
		go func() {
			defer wg.Done()
			_ = reg.Gather()
		}()
	}
	wg.Wait()

	// After all registrations, a final Gather must still render pool output.
	if out := reg.Gather(); !strings.Contains(out, "w2cpay_pgxpool_acquired_connections{pool=\"main\"}") {
		t.Fatalf("expected pool metrics after concurrent registration:\n%s", out)
	}
}
