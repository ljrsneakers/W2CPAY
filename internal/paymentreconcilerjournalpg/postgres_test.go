package paymentreconcilerjournalpg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

var _ func(*pgxpool.Pool) (*Repository, error) = New
var _ func(pgx.Tx) (*Repository, error) = NewTx
var _ func(*pgxpool.Pool) (*PromotionRepository, error) = NewPromotion
var _ func(pgx.Tx) (*PromotionRepository, error) = NewPromotionTx

type fakeRows struct {
	data [][]any
	i    int
	err  error
}

func (r *fakeRows) Next() bool { r.i++; return r.i <= len(r.data) }
func (r *fakeRows) Scan(dst ...any) error {
	v := r.data[r.i-1]
	for i, x := range v {
		switch d := dst[i].(type) {
		case *pgtype.UUID:
			*d = x.(pgtype.UUID)
		case *pgtype.Text:
			*d = x.(pgtype.Text)
		case *pgtype.Int8:
			*d = x.(pgtype.Int8)
		case *pgtype.Timestamptz:
			*d = x.(pgtype.Timestamptz)
		case *int32:
			*d = x.(int32)
		case *int64:
			*d = x.(int64)
		case *string:
			*d = x.(string)
		case *[]byte:
			*d = x.([]byte)
		}
	}
	return nil
}
func (r *fakeRows) Err() error { return r.err }
func (r *fakeRows) Close()     {}

type fakeDB struct {
	rows  rows
	sql   string
	args  []any
	calls int
}

func (d *fakeDB) Query(_ context.Context, s string, a ...any) (rows, error) {
	d.calls++
	d.sql = s
	d.args = a
	return d.rows, nil
}
func id(n byte) UUID                    { var x UUID; x[0] = n; x[6] = 0x40; x[8] = 0x80; return x }
func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
func token() LeaseToken {
	var x LeaseToken
	for i := range x.bytes {
		x.bytes[i] = byte(i + 1)
	}
	return x
}
func fence() Fence { x := token(); return Fence{id(1), 2, &x, 3} }
func mut(status MutationStatus, state State, exp, next bool) []any {
	now := time.Now()
	var e, n pgtype.Timestamptz
	if exp {
		e = ts(now)
	}
	if next {
		n = ts(now)
	}
	return []any{id(1).pg(), pgtype.Text{String: string(status), Valid: true}, pgtype.Text{String: string(state), Valid: true}, pgtype.Int8{Int64: 2, Valid: true}, pgtype.Int8{Int64: 3, Valid: true}, e, n}
}

func TestExactSQLContracts(t *testing.T) {
	all := []string{enqueueSQL, claimSQL, heartbeatSQL, markResolvingSQL, requeueSQL, completeSQL, terminalizeSQL, advanceEpochSQL}
	want := []string{"infra.enqueue_paid_reconciliation_request_v2($1::uuid,$2::integer)", "infra.claim_paid_reconciliation_requests_v2($1::integer,$2::uuid,$3::interval)", "infra.heartbeat_paid_reconciliation_request_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint,$5::interval)", "infra.mark_paid_reconciliation_resolving_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint)", "infra.requeue_paid_reconciliation_request_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint)", "infra.complete_paid_reconciliation_request_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint)", "infra.terminalize_paid_reconciliation_request_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint,$5::text)", "infra.advance_paid_reconciliation_primary_epoch_v2($1::bigint,$2::text)"}
	for i := range all {
		if all[i] != "SELECT * FROM "+want[i] {
			t.Fatalf("ABI %d: %s", i, all[i])
		}
		if strings.Contains(strings.ToUpper(all[i]), " INSERT ") || strings.Contains(strings.ToUpper(all[i]), " UPDATE ") || strings.Contains(strings.ToUpper(all[i]), " DELETE ") {
			t.Fatal("table DML")
		}
	}
}
func TestEnqueueExactlyOne(t *testing.T) {
	now := time.Now()
	d := &fakeDB{rows: &fakeRows{data: [][]any{{id(1).pg(), int32(10), string(StatePending), string(EnqueueStatusEnqueued), ts(now)}}}}
	r, _ := newRepository(d)
	o, e := r.Enqueue(context.Background(), id(1), 10)
	if e != nil || o.CreatedAt != now {
		t.Fatal(o, e)
	}
	if d.args[0].(pgtype.UUID) != id(1).pg() {
		t.Fatal("uuid codec")
	}
	d.rows = &fakeRows{}
	if _, e = r.Enqueue(context.Background(), id(1), 10); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
}
func TestClaimZeroAndManyRawToken(t *testing.T) {
	now := time.Now()
	tok := token()
	raw := append([]byte(nil), tok.bytes[:]...)
	row := []any{id(1).pg(), int32(10), string(StateLeased), id(2).pg(), int64(2), raw, int64(3), ts(now.Add(time.Minute)), ts(now), int32(1)}
	d := &fakeDB{rows: &fakeRows{}}
	r, _ := newRepository(d)
	o, e := r.Claim(context.Background(), 2, id(2), time.Minute)
	if e != nil || len(o) != 0 {
		t.Fatal(o, e)
	}
	d.rows = &fakeRows{data: [][]any{row}}
	o, e = r.Claim(context.Background(), 2, id(2), time.Minute)
	if e != nil || len(o) != 1 || o[0].LeaseToken == nil || o[0].LeaseToken.bytes != tok.bytes {
		t.Fatal(o, e)
	}
	for _, b := range raw {
		if b != 0 {
			t.Fatal("scan buffer not cleared")
		}
	}
	if d.args[2].(pgtype.Interval).Microseconds != time.Minute.Microseconds() {
		t.Fatal("interval")
	}
}
func TestClaimRejectsTokenAndCardinality(t *testing.T) {
	now := time.Now()
	bad := []any{id(1).pg(), int32(10), string(StateLeased), id(2).pg(), int64(2), []byte{1}, int64(3), ts(now), ts(now), int32(1)}
	d := &fakeDB{rows: &fakeRows{data: [][]any{bad}}}
	r, _ := newRepository(d)
	if _, e := r.Claim(context.Background(), 1, id(2), time.Minute); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
	validToken := token()
	bad[5] = validToken.bytes[:]
	d.rows = &fakeRows{data: [][]any{bad, bad}}
	if _, e := r.Claim(context.Background(), 1, id(2), time.Minute); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
}
func TestMutatorPatternsAndLostFence(t *testing.T) {
	cases := []struct {
		status    MutationStatus
		state     State
		exp, next bool
		call      func(*Repository) (MutationResult, error)
	}{{MutationExtended, StateLeased, true, false, func(r *Repository) (MutationResult, error) {
		return r.Heartbeat(context.Background(), fence(), time.Minute)
	}}, {MutationMarkedResolving, StateResolving, true, false, func(r *Repository) (MutationResult, error) { return r.MarkResolving(context.Background(), fence()) }}, {MutationRequeued, StatePending, false, true, func(r *Repository) (MutationResult, error) { return r.Requeue(context.Background(), fence()) }}, {MutationCompleted, StateCompleted, false, false, func(r *Repository) (MutationResult, error) { return r.Complete(context.Background(), fence()) }}, {MutationTerminalized, StateTerminal, false, false, func(r *Repository) (MutationResult, error) {
		return r.Terminalize(context.Background(), fence(), TerminalReasonMaxAttemptQuarantine)
	}}}
	for _, c := range cases {
		r, _ := newRepository(&fakeDB{rows: &fakeRows{data: [][]any{mut(c.status, c.state, c.exp, c.next)}}})
		if _, e := c.call(r); e != nil {
			t.Fatalf("%s: %v", c.status, e)
		}
	}
	lost := []any{id(1).pg(), pgtype.Text{String: string(MutationLostFence), Valid: true}, pgtype.Text{}, pgtype.Int8{}, pgtype.Int8{}, pgtype.Timestamptz{}, pgtype.Timestamptz{}}
	r, _ := newRepository(&fakeDB{rows: &fakeRows{data: [][]any{lost}}})
	if o, e := r.Complete(context.Background(), fence()); e != nil || o.MutationStatus != MutationLostFence {
		t.Fatal(o, e)
	}
}
func TestMutationRejectsBadNullPatternAndWrongStatus(t *testing.T) {
	r, _ := newRepository(&fakeDB{rows: &fakeRows{data: [][]any{mut(MutationRequeued, StatePending, true, true)}}})
	if _, e := r.Requeue(context.Background(), fence()); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
	r, _ = newRepository(&fakeDB{rows: &fakeRows{data: [][]any{mut(MutationCompleted, StateCompleted, false, false)}}})
	if _, e := r.MarkResolving(context.Background(), fence()); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
}
func TestCompleteHasNoCallerProof(t *testing.T) {
	d := &fakeDB{rows: &fakeRows{data: [][]any{mut(MutationCompleted, StateCompleted, false, false)}}}
	r, _ := newRepository(d)
	if _, e := r.Complete(context.Background(), fence()); e != nil {
		t.Fatal(e)
	}
	if len(d.args) != 4 {
		t.Fatalf("complete args=%d", len(d.args))
	}
}
func TestAdvanceEpoch(t *testing.T) {
	now := time.Now()
	d := &fakeDB{rows: &fakeRows{data: [][]any{{int64(7), int64(8), ts(now)}}}}
	r, _ := newPromotionRepository(d)
	o, e := r.AdvancePrimaryEpoch(context.Background(), 7, "promotion")
	if e != nil || o.ClusterEpoch != 8 {
		t.Fatal(o, e)
	}
}
func TestInvalidArgumentsDoNotCallDB(t *testing.T) {
	d := &fakeDB{}
	r, _ := newRepository(d)
	_, _ = r.Enqueue(context.Background(), UUID{}, 1)
	_, _ = r.Claim(context.Background(), 0, id(1), time.Minute)
	_, _ = r.Complete(context.Background(), Fence{})
	_, _ = r.Terminalize(context.Background(), fence(), "OTHER")
	p, _ := newPromotionRepository(d)
	_, _ = p.AdvancePrimaryEpoch(context.Background(), 0, "x")
	if d.calls != 0 {
		t.Fatal(d.calls)
	}
}

func TestTokenRedactionDestroyAndTemporaryArgumentClear(t *testing.T) {
	x := token()
	if fmt.Sprint(x) != "REDACTED" || fmt.Sprintf("%#v", x) != "REDACTED" {
		t.Fatal("format leak")
	}
	b, _ := json.Marshal(x)
	if string(b) != `"REDACTED"` {
		t.Fatal(string(b))
	}
	txt, _ := x.MarshalText()
	if string(txt) != "REDACTED" {
		t.Fatal(string(txt))
	}
	d := &fakeDB{rows: &fakeRows{data: [][]any{mut(MutationCompleted, StateCompleted, false, false)}}}
	r, _ := newRepository(d)
	f := Fence{id(1), 2, &x, 3}
	if _, e := r.Complete(context.Background(), f); e != nil {
		t.Fatal(e)
	}
	for _, v := range d.args[2].([]byte) {
		if v != 0 {
			t.Fatal("argument buffer not cleared")
		}
	}
	x.Destroy()
	if x.valid() {
		t.Fatal("destroy failed")
	}
}

func TestNilReceiverContextTypedNilAndEpochOverflow(t *testing.T) {
	var r *Repository
	if _, e := r.Enqueue(context.Background(), id(1), 1); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
	d := &fakeDB{}
	r, _ = newRepository(d)
	if _, e := r.Enqueue(nil, id(1), 1); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
	var typed *fakeDB
	if _, e := newRepository(typed); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
	if _, e := newPromotionRepository(typed); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
	p, _ := newPromotionRepository(d)
	if _, e := p.AdvancePrimaryEpoch(context.Background(), math.MaxInt64, "promotion"); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
}

func TestEnqueuedMustBePendingAndClaimOrder(t *testing.T) {
	now := time.Now()
	d := &fakeDB{rows: &fakeRows{data: [][]any{{id(1).pg(), int32(1), string(StateLeased), string(EnqueueStatusEnqueued), ts(now)}}}}
	r, _ := newRepository(d)
	if _, e := r.Enqueue(context.Background(), id(1), 1); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
	tok1, tok2 := token(), token()
	row := func(req byte, state State, next time.Time, tok *LeaseToken) []any {
		return []any{id(req).pg(), int32(1), string(state), id(2).pg(), int64(1), append([]byte(nil), tok.bytes[:]...), int64(1), ts(now.Add(time.Minute)), ts(next), int32(1)}
	}
	d.rows = &fakeRows{data: [][]any{row(1, StateLeased, now.Add(time.Second), &tok1), row(3, StateResolving, now, &tok2)}}
	if _, e := r.Claim(context.Background(), 2, id(2), time.Minute); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
	d.rows = &fakeRows{data: [][]any{row(1, StateLeased, now, &tok1), row(3, StateResolving, now, &tok2)}}
	if _, e := r.Claim(context.Background(), 2, id(2), time.Minute); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
}
func TestNewNil(t *testing.T) {
	if _, e := New(nil); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
	if _, e := NewPromotion(nil); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
	var tx pgx.Tx
	if _, e := NewTx(tx); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
	if _, e := NewPromotionTx(tx); !errors.Is(e, ErrInvalidArgument) {
		t.Fatal(e)
	}
}
