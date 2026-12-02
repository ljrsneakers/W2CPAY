package paymentreconcilerv2pg

import (
	"context"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"net"
	"strings"
	"testing"
	"time"
)

type resolverTestRows struct {
	scan   func(...any) error
	n, max int
	err    error
	closed bool
}

func (r *resolverTestRows) Next() bool          { r.n++; return r.n <= r.max }
func (r *resolverTestRows) Scan(v ...any) error { return r.scan(v...) }
func (r *resolverTestRows) Err() error          { return r.err }
func (r *resolverTestRows) Close()              { r.closed = true }

type resolverTestTx struct {
	rows                         resolverRows
	execSQL, querySQL            string
	execErr, queryErr, commitErr error
	rollbackErr                  error
	commits, rollbacks           int
}

func (t *resolverTestTx) Exec(_ context.Context, q string, _ ...any) (pgconnCommandTag, error) {
	t.execSQL = q
	return nil, t.execErr
}
func (t *resolverTestTx) Query(_ context.Context, q string, _ ...any) (resolverRows, error) {
	t.querySQL = q
	return t.rows, t.queryErr
}
func (t *resolverTestTx) Commit(context.Context) error {
	if rows, ok := t.rows.(*resolverTestRows); ok && !rows.closed {
		return errors.New("rows not closed before commit")
	}
	t.commits++
	return t.commitErr
}
func (t *resolverTestTx) Rollback(context.Context) error { t.rollbacks++; return t.rollbackErr }

type resolverTestConn struct {
	tx       *resolverTestTx
	released int
	beginErr error
}

func (c *resolverTestConn) BeginReadCommittedReadOnly(context.Context) (resolverTx, error) {
	return c.tx, c.beginErr
}
func (c *resolverTestConn) Release() { c.released++ }

type resolverTestBackend struct {
	c   *resolverTestConn
	err error
}

func (b *resolverTestBackend) Acquire(context.Context) (resolverConn, error) { return b.c, b.err }

func committedResolverRows() resolverRows {
	p := proof(1, result())
	return &resolverTestRows{max: 1, scan: func(v ...any) error {
		*v[0].(*pgtype.Text) = pgtype.Text{String: "COMMITTED", Valid: true}
		*v[1].(*pgtype.UUID) = id().pgUUID()
		*v[2].(*pgtype.Int4) = pgtype.Int4{Int32: 1, Valid: true}
		vals := []int64{1, 1, 1, 0, 0, 0}
		for i, x := range vals {
			*v[3+i].(*pgtype.Int8) = pgtype.Int8{Int64: x, Valid: true}
		}
		*v[9].(*pgtype.Int4) = pgtype.Int4{Int32: ExpectedABIVersion, Valid: true}
		*v[10].(*pgtype.Int4) = pgtype.Int4{Int32: ExpectedEvidenceVersion, Valid: true}
		*v[11].(*[]byte) = append([]byte(nil), p.EffectsDigest[:]...)
		*v[12].(*[]byte) = append([]byte(nil), p.ProofDigest[:]...)
		*v[13].(*pgtype.Timestamptz) = pgtype.Timestamptz{Time: p.CommittedAt, Valid: true}
		return nil
	}}
}
func absentResolverRows() resolverRows {
	return &resolverTestRows{max: 1, scan: func(v ...any) error {
		*v[0].(*pgtype.Text) = pgtype.Text{String: "ABSENT", Valid: true}
		*v[1].(*pgtype.UUID) = id().pgUUID()
		return nil
	}}
}

func TestLockedResolverCommittedTwoStatements(t *testing.T) {
	tx := &resolverTestTx{rows: committedResolverRows()}
	c := &resolverTestConn{tx: tx}
	r, _ := newLockedResolver(&resolverTestBackend{c: c})
	got, e := r.Resolve(context.Background(), id(), 1)
	if e != nil || got.Status != M29V2Committed || got.Proof == nil {
		t.Fatal(got, e)
	}
	if tx.execSQL != lockResolverSQL || tx.querySQL != resolveSQL || tx.commits != 1 || tx.rollbacks != 0 || c.released != 1 {
		t.Fatal("protocol drift")
	}
}
func TestLockedResolverAbsentExact(t *testing.T) {
	tx := &resolverTestTx{rows: absentResolverRows()}
	c := &resolverTestConn{tx: tx}
	r, _ := newLockedResolver(&resolverTestBackend{c: c})
	got, e := r.Resolve(context.Background(), id(), 1)
	if e != nil || got.Status != M29V2Absent || got.Proof != nil || tx.commits != 1 {
		t.Fatal(got, e)
	}
}
func TestLockedResolverMalformedRollsBack(t *testing.T) {
	rows := absentResolverRows().(*resolverTestRows)
	rows.scan = func(v ...any) error {
		*v[0].(*pgtype.Text) = pgtype.Text{String: "ABSENT", Valid: true}
		*v[1].(*pgtype.UUID) = id().pgUUID()
		*v[2].(*pgtype.Int4) = pgtype.Int4{Int32: 1, Valid: true}
		return nil
	}
	tx := &resolverTestTx{rows: rows}
	c := &resolverTestConn{tx: tx}
	r, _ := newLockedResolver(&resolverTestBackend{c: c})
	_, e := r.Resolve(context.Background(), id(), 1)
	if !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
	time.Sleep(time.Millisecond)
	if tx.rollbacks != 1 || tx.commits != 0 {
		t.Fatal("rollback missing")
	}
}
func TestLockedResolverRollbackFailureIsUnknown(t *testing.T) {
	tx := &resolverTestTx{rows: &resolverTestRows{max: 0, scan: func(...any) error { return nil }}, rollbackErr: errors.New("secret rollback detail")}
	r, _ := newLockedResolver(&resolverTestBackend{c: &resolverTestConn{tx: tx}})
	_, err := r.Resolve(context.Background(), id(), 1)
	if err == nil || errors.Is(err, ErrInvalidContract) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("rollback failure classification leaked or drifted: %v", err)
	}
}
func TestLockedResolverZeroRowsIsInvalidContract(t *testing.T) {
	tx := &resolverTestTx{rows: &resolverTestRows{max: 0, scan: func(...any) error { return nil }}}
	r, _ := newLockedResolver(&resolverTestBackend{c: &resolverTestConn{tx: tx}})
	_, err := r.Resolve(context.Background(), id(), 1)
	if !errors.Is(err, ErrInvalidContract) || tx.rollbacks != 1 {
		t.Fatalf("zero-row classification drift: %v", err)
	}
}
func TestLockedResolverRowsTransportFailureIsUnknown(t *testing.T) {
	tx := &resolverTestTx{rows: &resolverTestRows{max: 0, err: net.ErrClosed, scan: func(...any) error { return nil }}}
	r, _ := newLockedResolver(&resolverTestBackend{c: &resolverTestConn{tx: tx}})
	_, err := r.Resolve(context.Background(), id(), 1)
	if err == nil || errors.Is(err, ErrInvalidContract) || strings.Contains(err.Error(), net.ErrClosed.Error()) {
		t.Fatalf("rows transport classification leaked or drifted: %v", err)
	}
}
func TestLockedResolverScanConnectionLossIsUnknown(t *testing.T) {
	rows := &resolverTestRows{max: 1, scan: func(...any) error { return net.ErrClosed }}
	tx := &resolverTestTx{rows: rows}
	r, _ := newLockedResolver(&resolverTestBackend{c: &resolverTestConn{tx: tx}})
	_, err := r.Resolve(context.Background(), id(), 1)
	if err == nil || errors.Is(err, ErrInvalidContract) || strings.Contains(err.Error(), net.ErrClosed.Error()) {
		t.Fatalf("connection loss classification leaked or drifted: %v", err)
	}
}
func TestLockedResolverSQLStateClassification(t *testing.T) {
	for _, tc := range []struct {
		code       string
		isContract bool
	}{{"42883", true}, {"08006", false}, {"57014", false}} {
		t.Run(tc.code, func(t *testing.T) {
			tx := &resolverTestTx{execErr: &pgconn.PgError{Code: tc.code, Message: "secret database detail"}}
			r, _ := newLockedResolver(&resolverTestBackend{c: &resolverTestConn{tx: tx}})
			_, err := r.Resolve(context.Background(), id(), 1)
			if errors.Is(err, ErrInvalidContract) != tc.isContract || strings.Contains(err.Error(), "secret") {
				t.Fatalf("classification drift: %v", err)
			}
		})
	}
}

type decodeColumns struct {
	status        pgtype.Text
	rid           pgtype.UUID
	limit         pgtype.Int4
	counters      [6]pgtype.Int8
	abi, evidence pgtype.Int4
	effects       []byte
	digest        []byte
	at            pgtype.Timestamptz
}

func validDecodeColumns() decodeColumns {
	p := proof(1, result())
	c := decodeColumns{
		status:   pgtype.Text{String: "COMMITTED", Valid: true},
		rid:      id().pgUUID(),
		limit:    pgtype.Int4{Int32: 1, Valid: true},
		abi:      pgtype.Int4{Int32: ExpectedABIVersion, Valid: true},
		evidence: pgtype.Int4{Int32: ExpectedEvidenceVersion, Valid: true},
		effects:  append([]byte(nil), p.EffectsDigest[:]...),
		digest:   append([]byte(nil), p.ProofDigest[:]...),
		at:       pgtype.Timestamptz{Time: p.CommittedAt, Valid: true},
	}
	for i, value := range []int64{1, 1, 1, 0, 0, 0} {
		c.counters[i] = pgtype.Int8{Int64: value, Valid: true}
	}
	return c
}

func TestDecodeResolutionRejectsEveryCommittedColumnMutation(t *testing.T) {
	mutations := map[string]func(*decodeColumns){
		"status_null":       func(c *decodeColumns) { c.status.Valid = false },
		"status_wrong":      func(c *decodeColumns) { c.status.String = "PAID" },
		"uuid_null":         func(c *decodeColumns) { c.rid.Valid = false },
		"uuid_wrong":        func(c *decodeColumns) { c.rid.Bytes[15]++ },
		"limit_null":        func(c *decodeColumns) { c.limit.Valid = false },
		"limit_wrong":       func(c *decodeColumns) { c.limit.Int32++ },
		"counter0_null":     func(c *decodeColumns) { c.counters[0].Valid = false },
		"counter1_null":     func(c *decodeColumns) { c.counters[1].Valid = false },
		"counter2_null":     func(c *decodeColumns) { c.counters[2].Valid = false },
		"counter3_null":     func(c *decodeColumns) { c.counters[3].Valid = false },
		"counter4_null":     func(c *decodeColumns) { c.counters[4].Valid = false },
		"counter5_null":     func(c *decodeColumns) { c.counters[5].Valid = false },
		"counter_bounds":    func(c *decodeColumns) { c.counters[0].Int64 = -1 },
		"counter_partition": func(c *decodeColumns) { c.counters[1].Int64++ },
		"abi_null":          func(c *decodeColumns) { c.abi.Valid = false },
		"abi_wrong":         func(c *decodeColumns) { c.abi.Int32++ },
		"evidence_null":     func(c *decodeColumns) { c.evidence.Valid = false },
		"evidence_wrong":    func(c *decodeColumns) { c.evidence.Int32++ },
		"effects_nil":       func(c *decodeColumns) { c.effects = nil },
		"effects_empty":     func(c *decodeColumns) { c.effects = []byte{} },
		"effects_31":        func(c *decodeColumns) { c.effects = c.effects[:31] },
		"effects_33":        func(c *decodeColumns) { c.effects = append(c.effects, 0) },
		"effects_zero":      func(c *decodeColumns) { clear(c.effects) },
		"effects_tamper":    func(c *decodeColumns) { c.effects[0] ^= 1 },
		"proof_nil":         func(c *decodeColumns) { c.digest = nil },
		"proof_empty":       func(c *decodeColumns) { c.digest = []byte{} },
		"proof_31":          func(c *decodeColumns) { c.digest = c.digest[:31] },
		"proof_33":          func(c *decodeColumns) { c.digest = append(c.digest, 0) },
		"proof_zero":        func(c *decodeColumns) { clear(c.digest) },
		"proof_tamper":      func(c *decodeColumns) { c.digest[0] ^= 1 },
		"timestamp_null":    func(c *decodeColumns) { c.at.Valid = false },
		"timestamp_zero":    func(c *decodeColumns) { c.at.Time = time.Time{} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			c := validDecodeColumns()
			mutate(&c)
			_, err := decodeResolution(c.status, c.rid, c.limit, c.counters, c.abi, c.evidence, c.effects, c.digest, c.at, id(), 1)
			if !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("mutation accepted: %v", err)
			}
		})
	}
}

func TestDecodeResolutionAbsentRequiresColumnsThreeThroughFourteenNull(t *testing.T) {
	for column := 3; column <= 14; column++ {
		t.Run(fmt.Sprintf("column_%d", column), func(t *testing.T) {
			c := decodeColumns{status: pgtype.Text{String: "ABSENT", Valid: true}, rid: id().pgUUID()}
			switch {
			case column == 3:
				c.limit = pgtype.Int4{Int32: 1, Valid: true}
			case column >= 4 && column <= 9:
				c.counters[column-4] = pgtype.Int8{Int64: 1, Valid: true}
			case column == 10:
				c.abi = pgtype.Int4{Int32: 1, Valid: true}
			case column == 11:
				c.evidence = pgtype.Int4{Int32: 1, Valid: true}
			case column == 12:
				c.effects = []byte{1}
			case column == 13:
				c.digest = []byte{1}
			case column == 14:
				c.at = pgtype.Timestamptz{Time: time.Now(), Valid: true}
			}
			_, err := decodeResolution(c.status, c.rid, c.limit, c.counters, c.abi, c.evidence, c.effects, c.digest, c.at, id(), 1)
			if !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("ABSENT column %d accepted", column)
			}
		})
	}
}
func TestLockedResolverCancelAndCardinality(t *testing.T) {
	tx := &resolverTestTx{execErr: context.Canceled}
	c := &resolverTestConn{tx: tx}
	r, _ := newLockedResolver(&resolverTestBackend{c: c})
	_, e := r.Resolve(context.Background(), id(), 1)
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	rows := committedResolverRows().(*resolverTestRows)
	rows.max = 2
	tx = &resolverTestTx{rows: rows}
	r, _ = newLockedResolver(&resolverTestBackend{c: &resolverTestConn{tx: tx}})
	_, e = r.Resolve(context.Background(), id(), 1)
	if !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
}
func TestLockedResolverValidation(t *testing.T) {
	if _, e := NewLockedResolver(nil); !errors.Is(e, ErrInvalidConfiguration) {
		t.Fatal(e)
	}
	var r *LockedResolver
	if _, e := r.Resolve(context.Background(), id(), 1); !errors.Is(e, ErrInvalidConfiguration) {
		t.Fatal(e)
	}
}
