package fulfillmentholdpg

import (
	"context"
	"strings"
	"testing"
)

type stubRow struct{ scan func(...any) error }

func (r stubRow) Scan(dest ...any) error { return r.scan(dest...) }

type stubQueryer struct {
	query string
	args  []any
	row   stubRow
}

func (q *stubQueryer) QueryRow(_ context.Context, query string, args ...any) rowScanner {
	q.query = query
	q.args = args
	return q.row
}

func TestEscalateUsesOnlyAggregateTimeoutFunction(t *testing.T) {
	q := &stubQueryer{row: stubRow{scan: func(d ...any) error {
		*d[0].(*int64) = 3
		*d[1].(*int64) = 2
		*d[2].(*int64) = 2
		*d[3].(*int64) = 1
		return nil
	}}}
	r, _ := newRepository(q)
	result, err := r.Escalate(context.Background(), 17)
	if err != nil {
		t.Fatal(err)
	}
	if result.Examined != 3 || result.Escalated != 2 || result.Alerted != 2 || result.Skipped != 1 {
		t.Fatalf("result %#v", result)
	}
	if !strings.Contains(q.query, "fulfillment.process_hold_timeouts_v1") || len(q.args) != 1 || q.args[0] != 17 {
		t.Fatalf("query=%q args=%#v", q.query, q.args)
	}
	for _, forbidden := range []string{"fulfilled", "invoice_id", "ack_deadline", "manual_review_at"} {
		if strings.Contains(strings.ToLower(processSQL), forbidden) {
			t.Fatalf("process SQL exposes forbidden %q", forbidden)
		}
	}
}

func TestBoundaryPinsExistingWorkerSearchPath(t *testing.T) {
	if !strings.Contains(boundarySQL, "search_path=pg_catalog, payments, infra, merchant, audit'") || strings.Contains(boundarySQL, "audit, fulfillment") {
		t.Fatalf("boundary drift: %s", boundarySQL)
	}
}
