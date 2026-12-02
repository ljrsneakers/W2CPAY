// Package metrics provides a small, dependency-free metrics registry that
// renders the Prometheus text exposition format (version 0.0.4).
//
// It deliberately mirrors the hand-rolled, zero-dependency style of the health
// package instead of pulling in a telemetry library and its transitive
// dependencies: the module graph of this payment backend is kept intentionally
// minimal and under tight release control, and the operational surface needed
// today is a handful of counters plus Go runtime gauges.
//
// The label surface is intentionally narrow. The only labelled series is the
// built-in HTTP request counter, keyed by (method, route template, status).
// Every dimension is bounded by construction so an unauthenticated caller
// cannot inflate series cardinality: the method is normalized to a fixed set of
// known HTTP verbs (anything else collapses to "other"), the route is the
// matched template with unmatched requests bucketed under "unmatched", and the
// status is a numeric HTTP code. There is deliberately no API to label a series
// by invoice, store, amount, or transaction id: high-cardinality labels blow up
// scrape cardinality and can leak money-path identifiers, so they are excluded
// by construction rather than by convention.
//
// The optional pgxpool connection-pool gauges follow the same discipline: they
// carry a single "pool" label drawn from a small fixed set (main/auth/readonly),
// so they add no unbounded cardinality. Their values are connection-pool counts
// only — acquired/idle/total/max/constructing connections and acquire counters —
// and carry no invoice, store, amount, or transaction-id information; the metrics
// package never queries the database, it only invokes a caller-supplied snapshot
// callback at scrape time.
//
// A single unlabeled gauge, w2cpay_http_requests_in_flight, tracks the number of
// requests currently being served as a live saturation signal; being unlabeled
// it adds no series cardinality.
//
// Request latency is recorded in a companion histogram,
// w2cpay_http_request_duration_seconds, keyed by the matched route template
// alone. method and status are deliberately left off the histogram (they stay on
// the request counter): a histogram already emits len(buckets)+2 samples per
// label combination, so folding in method and status would multiply the scrape
// cardinality several-fold. The route set is fixed by construction and the bucket
// bounds are a fixed list, so the histogram's series count is bounded too.
package metrics

import (
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// contentType is the Prometheus text exposition format, version 0.0.4.
const contentType = "text/plain; version=0.0.4; charset=utf-8"

var (
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
)

// Registry is a minimal counter registry rendered as Prometheus text, plus a
// fixed set of Go runtime gauges gathered live at scrape time. The zero value
// is not usable; construct one with New.
type Registry struct {
	httpRequests *CounterVec

	// httpDuration records request latency in seconds as a cumulative histogram,
	// keyed by matched route template only (see the package doc for why method and
	// status are deliberately excluded).
	httpDuration *HistogramVec

	// inFlight is the number of HTTP requests currently being served. It is
	// incremented at the start of HTTPMiddleware and decremented via defer (so it
	// stays balanced even if a downstream handler panics) when the request
	// completes. It is an unlabeled gauge, so it adds no series cardinality.
	inFlight atomic.Int64

	// mu guards poolSources, which is mutated by RegisterPoolStats (startup) and
	// read by Gather (scrape time). Kept separate from the per-CounterVec locks.
	mu          sync.Mutex
	poolSources []PoolStatSource
}

// PoolStat is a pgx-decoupled snapshot of a connection pool's saturation
// counters. The metrics package never imports pgx; the caller adapts a
// *pgxpool.Stat into this plain struct inside a PoolStatSource.Read callback.
type PoolStat struct {
	AcquiredConns        int32
	IdleConns            int32
	TotalConns           int32
	MaxConns             int32
	ConstructingConns    int32
	AcquireCount         int64
	EmptyAcquireCount    int64
	CanceledAcquireCount int64
}

// PoolStatSource names a connection pool and supplies a callback that reads a
// fresh snapshot at scrape time. Name is used as the "pool" label value and must
// come from a small fixed set (main/auth/readonly) so pool cardinality stays
// bounded by construction.
type PoolStatSource struct {
	Name string
	Read func() PoolStat
}

// poolMetric describes one rendered pgxpool series family: a metric name shared
// across all pools, its help text and type, and how to extract the value for a
// given pool snapshot. Values are widened to int64 for uniform rendering.
type poolMetric struct {
	name string
	help string
	typ  string
	read func(PoolStat) int64
}

// poolLabelNames is the fixed, single-element label set for pool metrics.
var poolLabelNames = []string{"pool"}

// poolMetrics is the ordered, fixed catalog of pgxpool series families. The
// order here is the render order; within each family the pools are sorted by
// name for deterministic output.
var poolMetrics = []poolMetric{
	{"w2cpay_pgxpool_acquired_connections", "Number of currently acquired connections in the pool.", "gauge", func(s PoolStat) int64 { return int64(s.AcquiredConns) }},
	{"w2cpay_pgxpool_idle_connections", "Number of currently idle connections in the pool.", "gauge", func(s PoolStat) int64 { return int64(s.IdleConns) }},
	{"w2cpay_pgxpool_total_connections", "Total number of connections currently in the pool (acquired plus idle plus constructing).", "gauge", func(s PoolStat) int64 { return int64(s.TotalConns) }},
	{"w2cpay_pgxpool_max_connections", "Maximum number of connections the pool is allowed to open.", "gauge", func(s PoolStat) int64 { return int64(s.MaxConns) }},
	{"w2cpay_pgxpool_constructing_connections", "Number of connections currently being constructed in the pool.", "gauge", func(s PoolStat) int64 { return int64(s.ConstructingConns) }},
	{"w2cpay_pgxpool_acquire_count_total", "Cumulative count of successful connection acquisitions from the pool.", "counter", func(s PoolStat) int64 { return s.AcquireCount }},
	{"w2cpay_pgxpool_empty_acquire_count_total", "Cumulative count of acquisitions that had to wait because the pool was empty (a key saturation signal).", "counter", func(s PoolStat) int64 { return s.EmptyAcquireCount }},
	{"w2cpay_pgxpool_canceled_acquire_count_total", "Cumulative count of connection acquisitions canceled by a context.", "counter", func(s PoolStat) int64 { return s.CanceledAcquireCount }},
}

// RegisterPoolStats appends connection-pool snapshot sources to the registry.
// It is intended to be called once during startup wiring, before the /metrics
// route is served. Sources with a nil Read callback are ignored so a scrape can
// never panic on the exposition path. Registration is append-only and guarded by
// a mutex so it is safe to interleave with Gather.
func (r *Registry) RegisterPoolStats(sources ...PoolStatSource) {
	r.mu.Lock()
	r.poolSources = append(r.poolSources, sources...)
	r.mu.Unlock()
}

// New constructs a Registry with the built-in HTTP request counter installed.
func New() *Registry {
	return &Registry{
		httpRequests: newCounterVec(
			"w2cpay_http_requests_total",
			"Total number of HTTP requests handled, by method, route template and status.",
			[]string{"method", "route", "status"},
		),
		httpDuration: newHistogramVec(
			"w2cpay_http_request_duration_seconds",
			"HTTP request latency in seconds, by matched route template.",
			[]string{"route"},
			durationBuckets,
		),
	}
}

// CounterVec is a set of monotonically increasing counters sharing a metric
// name and a fixed list of label names.
type CounterVec struct {
	name       string
	help       string
	labelNames []string

	mu     sync.Mutex
	series map[string]*counter
}

type counter struct {
	labelValues []string
	value       atomic.Int64
}

func newCounterVec(name, help string, labelNames []string) *CounterVec {
	return &CounterVec{
		name:       name,
		help:       help,
		labelNames: labelNames,
		series:     make(map[string]*counter),
	}
}

// Inc increments by one the counter identified by labelValues. The number of
// values must match the vector's label names; a mismatch is ignored so that a
// metrics call can never panic on a request path.
func (v *CounterVec) Inc(labelValues ...string) {
	if len(labelValues) != len(v.labelNames) {
		return
	}
	key := strings.Join(labelValues, "\x00")
	v.mu.Lock()
	c := v.series[key]
	if c == nil {
		c = &counter{labelValues: append([]string(nil), labelValues...)}
		v.series[key] = c
	}
	v.mu.Unlock()
	c.value.Add(1)
}

func (v *CounterVec) write(b *strings.Builder) {
	v.mu.Lock()
	series := make([]*counter, 0, len(v.series))
	for _, c := range v.series {
		series = append(series, c)
	}
	v.mu.Unlock()

	sort.Slice(series, func(i, j int) bool {
		return strings.Join(series[i].labelValues, "\x00") <
			strings.Join(series[j].labelValues, "\x00")
	})

	writeHelpType(b, v.name, v.help, "counter")
	for _, c := range series {
		b.WriteString(v.name)
		writeLabels(b, v.labelNames, c.labelValues)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(c.value.Load(), 10))
		b.WriteByte('\n')
	}
}

// durationBuckets is the fixed, ascending set of cumulative histogram bucket
// upper bounds (in seconds) for w2cpay_http_request_duration_seconds. It matches
// the Prometheus client default latency buckets, which span sub-millisecond to
// ten-second responses — the useful range for an HTTP payment API. The set is
// fixed at construction; there is no API to add buckets at runtime, so each
// series emits a bounded len(buckets)+2 samples.
var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// HistogramVec is a set of cumulative histograms sharing a metric name, a fixed
// list of label names and a fixed list of bucket upper bounds. Like CounterVec it
// is safe for concurrent use and never panics on a request path (a label-count
// mismatch is ignored rather than fatal).
//
// Only latency is recorded here, keyed by the matched route template alone.
// method and status are deliberately excluded (they remain on the request
// counter): see the package doc for the cardinality rationale.
type HistogramVec struct {
	name       string
	help       string
	labelNames []string
	buckets    []float64

	mu     sync.Mutex
	series map[string]*histogram
}

// histogram holds one label combination's bucket counts and running totals.
// bucketCounts[i] is the number of observations that fell into bucket i alone
// (buckets[i-1] < value <= buckets[i]); it is NOT pre-cumulated — write()
// accumulates it into the cumulative "le" counts at render time. Observations
// larger than the last bucket land in none of bucketCounts and are visible only
// in count, which is the implicit +Inf bucket. Its own mutex guards the counts
// and the float sum: an atomic float would need a bits/CAS loop, whereas a
// per-series lock is simpler and only ever contends within a single route.
type histogram struct {
	labelValues  []string
	mu           sync.Mutex
	bucketCounts []uint64
	sum          float64
	count        uint64
}

func newHistogramVec(name, help string, labelNames []string, buckets []float64) *HistogramVec {
	return &HistogramVec{
		name:       name,
		help:       help,
		labelNames: labelNames,
		buckets:    buckets,
		series:     make(map[string]*histogram),
	}
}

// Observe records one value (in the metric's base unit, seconds) against the
// series identified by labelValues. The number of values must match the vector's
// label names; a mismatch is ignored so that a metrics call can never panic on a
// request path.
func (v *HistogramVec) Observe(value float64, labelValues ...string) {
	if len(labelValues) != len(v.labelNames) {
		return
	}
	key := strings.Join(labelValues, "\x00")
	v.mu.Lock()
	h := v.series[key]
	if h == nil {
		h = &histogram{
			labelValues:  append([]string(nil), labelValues...),
			bucketCounts: make([]uint64, len(v.buckets)),
		}
		v.series[key] = h
	}
	v.mu.Unlock()

	h.mu.Lock()
	for i, upper := range v.buckets {
		if value <= upper {
			h.bucketCounts[i]++
			break
		}
	}
	h.sum += value
	h.count++
	h.mu.Unlock()
}

func (v *HistogramVec) write(b *strings.Builder) {
	v.mu.Lock()
	series := make([]*histogram, 0, len(v.series))
	for _, h := range v.series {
		series = append(series, h)
	}
	v.mu.Unlock()

	sort.Slice(series, func(i, j int) bool {
		return strings.Join(series[i].labelValues, "\x00") <
			strings.Join(series[j].labelValues, "\x00")
	})

	writeHelpType(b, v.name, v.help, "histogram")

	// The _bucket samples carry one extra label, "le", appended to the vector's
	// own label names; _sum and _count carry only the vector's labels.
	bucketLabelNames := append(append([]string(nil), v.labelNames...), "le")

	for _, h := range series {
		h.mu.Lock()
		counts := append([]uint64(nil), h.bucketCounts...)
		sum := h.sum
		total := h.count
		h.mu.Unlock()

		var cumulative uint64
		for i, upper := range v.buckets {
			cumulative += counts[i]
			values := append(append([]string(nil), h.labelValues...), formatBucketBound(upper))
			b.WriteString(v.name)
			b.WriteString("_bucket")
			writeLabels(b, bucketLabelNames, values)
			b.WriteByte(' ')
			b.WriteString(strconv.FormatUint(cumulative, 10))
			b.WriteByte('\n')
		}
		// The +Inf bucket always equals the total observation count.
		infValues := append(append([]string(nil), h.labelValues...), "+Inf")
		b.WriteString(v.name)
		b.WriteString("_bucket")
		writeLabels(b, bucketLabelNames, infValues)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(total, 10))
		b.WriteByte('\n')

		b.WriteString(v.name)
		b.WriteString("_sum")
		writeLabels(b, v.labelNames, h.labelValues)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatFloat(sum, 'g', -1, 64))
		b.WriteByte('\n')

		b.WriteString(v.name)
		b.WriteString("_count")
		writeLabels(b, v.labelNames, h.labelValues)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(total, 10))
		b.WriteByte('\n')
	}
}

// formatBucketBound renders a bucket upper bound as Prometheus expects in the le
// label: a minimal decimal (e.g. "0.005", "1", "2.5"). The buckets in use are
// all >= 0.005, so the 'g' format never falls back to scientific notation.
func formatBucketBound(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Gather renders the current metrics in the Prometheus text exposition format.
func (r *Registry) Gather() string {
	var b strings.Builder
	r.httpRequests.write(&b)
	r.httpDuration.write(&b)
	r.writeInFlight(&b)
	r.writePoolMetrics(&b)
	writeRuntimeMetrics(&b)
	return b.String()
}

// writePoolMetrics renders the registered pgxpool snapshots. The exposition is
// grouped by metric name: each series family gets exactly one HELP/TYPE header,
// followed by one line per pool sorted by pool name for deterministic output. If
// no sources are registered, nothing is written — not even a HELP/TYPE — so the
// exposition is byte-for-byte unchanged when pool stats are not wired.
func (r *Registry) writePoolMetrics(b *strings.Builder) {
	r.mu.Lock()
	sources := append([]PoolStatSource(nil), r.poolSources...)
	r.mu.Unlock()

	type snapshot struct {
		name string
		stat PoolStat
	}
	snaps := make([]snapshot, 0, len(sources))
	for _, s := range sources {
		if s.Read == nil {
			continue
		}
		snaps = append(snaps, snapshot{name: s.Name, stat: s.Read()})
	}
	if len(snaps) == 0 {
		return
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].name < snaps[j].name })

	for _, m := range poolMetrics {
		writeHelpType(b, m.name, m.help, m.typ)
		for _, sn := range snaps {
			b.WriteString(m.name)
			writeLabels(b, poolLabelNames, []string{sn.name})
			b.WriteByte(' ')
			b.WriteString(strconv.FormatInt(m.read(sn.stat), 10))
			b.WriteByte('\n')
		}
	}
}

// writeInFlight renders the unlabeled in-flight request gauge. Unlike the pool
// metrics it is always emitted (even at zero), like the Go runtime gauges, since
// a live saturation signal is meaningful on every scrape.
func (r *Registry) writeInFlight(b *strings.Builder) {
	writeHelpType(b, "w2cpay_http_requests_in_flight", "Number of HTTP requests currently being served.", "gauge")
	b.WriteString("w2cpay_http_requests_in_flight ")
	b.WriteString(strconv.FormatInt(r.inFlight.Load(), 10))
	b.WriteByte('\n')
}

func writeRuntimeMetrics(b *strings.Builder) {
	writeHelpType(b, "go_info", "Information about the Go environment.", "gauge")
	b.WriteString(`go_info{version="`)
	b.WriteString(labelEscaper.Replace(runtime.Version()))
	b.WriteString("\"} 1\n")

	writeHelpType(b, "go_goroutines", "Number of goroutines that currently exist.", "gauge")
	b.WriteString("go_goroutines ")
	b.WriteString(strconv.Itoa(runtime.NumGoroutine()))
	b.WriteByte('\n')

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	writeUintGauge(b, "go_memstats_alloc_bytes", "Number of bytes allocated and still in use.", ms.Alloc)
	writeUintGauge(b, "go_memstats_heap_inuse_bytes", "Number of heap bytes that are in use.", ms.HeapInuse)
	writeUintGauge(b, "go_memstats_sys_bytes", "Number of bytes obtained from the OS.", ms.Sys)
}

func writeUintGauge(b *strings.Builder, name, help string, v uint64) {
	writeHelpType(b, name, help, "gauge")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(strconv.FormatUint(v, 10))
	b.WriteByte('\n')
}

func writeHelpType(b *strings.Builder, name, help, typ string) {
	b.WriteString("# HELP ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(helpEscaper.Replace(help))
	b.WriteByte('\n')
	b.WriteString("# TYPE ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(typ)
	b.WriteByte('\n')
}

func writeLabels(b *strings.Builder, names, values []string) {
	if len(names) == 0 {
		return
	}
	b.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(name)
		b.WriteString(`="`)
		b.WriteString(labelEscaper.Replace(values[i]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
}

// Handler returns a gin handler that serves the exposition over GET.
func (r *Registry) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Content-Type", contentType)
		c.String(http.StatusOK, r.Gather())
	}
}

// Register mounts GET /metrics on the router, mirroring health.Service.Register.
//
// Like the health endpoints, /metrics is unauthenticated: it exposes no
// money-path data — only request counts by bounded labels and Go runtime
// gauges — and is expected to be reachable only from the internal scrape
// network, with the reverse proxy / host firewall keeping it off the public
// surface.
func (r *Registry) Register(router gin.IRouter) {
	router.GET("/metrics", r.Handler())
}

// knownMethods is the fixed set of HTTP methods allowed to appear verbatim in
// the "method" label. The request method is otherwise attacker-controlled:
// net/http accepts any RFC 7230 token as a method, so without this clamp an
// unauthenticated client could mint unbounded distinct label values (curl -X
// AAAA1, -X AAAA2, ...) and grow the series map without limit — a remote OOM.
// Anything outside this set collapses to "other" to keep the method dimension
// bounded by construction.
var knownMethods = map[string]struct{}{
	http.MethodGet:     {},
	http.MethodHead:    {},
	http.MethodPost:    {},
	http.MethodPut:     {},
	http.MethodPatch:   {},
	http.MethodDelete:  {},
	http.MethodConnect: {},
	http.MethodOptions: {},
	http.MethodTrace:   {},
}

func normalizeMethod(method string) string {
	if _, ok := knownMethods[method]; ok {
		return method
	}
	return "other"
}

// HTTPMiddleware counts every request by method, matched route template and
// response status. It records after the handler chain returns; installed as the
// outermost middleware (before Recovery) it observes the final status even of
// requests whose panic was recovered downstream. Every label stays bounded so
// an unauthenticated caller cannot inflate cardinality: the method is normalized
// to a fixed verb set (unknown verbs collapse to "other") and unmatched routes
// are bucketed under the route "unmatched".
func (r *Registry) HTTPMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()
		r.inFlight.Add(1)
		defer r.inFlight.Add(-1)
		c.Next()
		route := c.FullPath()
		if route == "" {
			route = "unmatched"
		}
		r.httpRequests.Inc(normalizeMethod(c.Request.Method), route, strconv.Itoa(c.Writer.Status()))
		r.httpDuration.Observe(time.Since(started).Seconds(), route)
	}
}
