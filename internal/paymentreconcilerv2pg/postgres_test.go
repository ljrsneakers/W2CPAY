package paymentreconcilerv2pg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type sf func(...any) error

func (f sf) Scan(v ...any) error { return f(v...) }

type rs struct {
	row    rowScanner
	n, max int
	err    error
}

func (r *rs) Next() bool          { r.n++; return r.n <= r.max }
func (r *rs) Scan(v ...any) error { return r.row.Scan(v...) }
func (r *rs) Err() error          { return r.err }
func (r *rs) Close()              {}

type tx struct {
	rows      []rowScanner
	i         int
	commitErr error
	args      [][]any
}

func (t *tx) QueryRow(context.Context, string, ...any) rowScanner { r := t.rows[t.i]; t.i++; return r }
func (t *tx) Query(_ context.Context, _ string, a ...any) (rows, error) {
	t.args = append(t.args, a)
	r := t.rows[t.i]
	t.i++
	return &rs{row: r, max: 1}, nil
}
func (t *tx) Commit(context.Context) error   { return t.commitErr }
func (t *tx) Rollback(context.Context) error { return nil }

type bg struct {
	ts []*tx
	i  int
}

func (b *bg) BeginSerializable(context.Context) (transaction, error) {
	x := b.ts[b.i]
	b.i++
	return x, nil
}

type resolver struct {
	status   M29V2ResolutionStatus
	statuses []M29V2ResolutionStatus
	proof    *M29V2Proof
	ids      []RequestID
	limits   []int32
	err      error
}

func (r *resolver) Resolve(_ context.Context, id RequestID, l int32) (M29V2Resolution, error) {
	r.ids = append(r.ids, id)
	r.limits = append(r.limits, l)
	status := r.status
	if len(r.statuses) >= len(r.ids) {
		status = r.statuses[len(r.ids)-1]
	}
	p := r.proof
	if status == M29V2Absent {
		p = nil
	}
	return M29V2Resolution{Status: status, Proof: p}, r.err
}
func bound(ok bool) rowScanner { return sf(func(v ...any) error { *v[0].(*bool) = ok; return nil }) }
func vals(v ...int64) rowScanner {
	return sf(func(d ...any) error {
		for i := range v {
			*d[i].(*int64) = v[i]
		}
		return nil
	})
}
func id() RequestID       { x := RequestID{}; x[0] = 1; x[6] = 0x40; x[8] = 0x80; return x }
func result() M29V2Result { return M29V2Result{Examined: 1, Reconciled: 1, Escalated: 1} }
func proof(l int32, r M29V2Result) *M29V2Proof {
	p := &M29V2Proof{RequestID: id(), Limit: l, Result: r, ABIVersion: ExpectedABIVersion, EvidenceVersion: ExpectedEvidenceVersion, CommittedAt: time.Now()}
	p.EffectsDigest[0] = 1
	p.ProofDigest = computeProofDigest(*p)
	return p
}
func TestCallerRequestRequired(t *testing.T) {
	r, _ := newRepository(&bg{}, 1)
	if _, e := r.ProcessPaidReconciliationV2(context.Background(), RequestID{}, 1); !errors.Is(e, ErrInvalidConfiguration) {
		t.Fatal(e)
	}
}
func TestNormalCommitRequiresLedgerProof(t *testing.T) {
	x := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}}
	rv := &resolver{status: M29V2Committed, proof: proof(1, result())}
	r, _ := newRepositoryWithResolver(&bg{ts: []*tx{x}}, rv, 1)
	got, e := r.ProcessPaidReconciliationV2(context.Background(), id(), 1)
	if e != nil || got != result() {
		t.Fatalf("%+v %v", got, e)
	}
	if x.args[0][0].(pgtype.UUID) != id().pgUUID() || rv.ids[0] != id() || rv.limits[0] != 1 {
		t.Fatal("identity drift")
	}
}
func TestCommitUnknownCommittedExact(t *testing.T) {
	x := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}, commitErr: errors.New("lost")}
	rv := &resolver{status: M29V2Committed, proof: proof(1, result())}
	r, _ := newRepositoryWithResolver(&bg{ts: []*tx{x}}, rv, 1)
	if _, e := r.ProcessPaidReconciliationV2(context.Background(), id(), 1); e != nil {
		t.Fatal(e)
	}
}
func TestAbsentReplaysSameID(t *testing.T) {
	a := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}, commitErr: errors.New("lost")}
	b := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}}
	rv := &resolver{statuses: []M29V2ResolutionStatus{M29V2Absent, M29V2Committed}, proof: proof(1, result())}
	r, _ := newRepositoryWithResolver(&bg{ts: []*tx{a, b}}, rv, 2)
	_, e := r.ProcessPaidReconciliationV2(context.Background(), id(), 1)
	if e != nil {
		t.Fatal(e)
	}
	if a.args[0][0].(pgtype.UUID) != b.args[0][0].(pgtype.UUID) {
		t.Fatal("new request")
	}
}
func TestUnknownNoReplay(t *testing.T) {
	x := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}, commitErr: errors.New("lost")}
	rv := &resolver{status: M29V2Unknown}
	b := &bg{ts: []*tx{x}}
	r, _ := newRepositoryWithResolver(b, rv, 3)
	if _, e := r.ProcessPaidReconciliationV2(context.Background(), id(), 1); !errors.Is(e, ErrCommitOutcomeUnknown) {
		t.Fatal(e)
	}
	if b.i != 1 {
		t.Fatal("replayed")
	}
}
func TestProofMismatchRejected(t *testing.T) {
	for _, p := range []*M29V2Proof{nil, proof(2, result()), proof(1, M29V2Result{})} {
		x := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}}
		r, _ := newRepositoryWithResolver(&bg{ts: []*tx{x}}, &resolver{status: M29V2Committed, proof: p}, 1)
		if _, e := r.ProcessPaidReconciliationV2(context.Background(), id(), 1); !errors.Is(e, ErrInvalidContract) {
			t.Fatal(e)
		}
	}
}
func TestSerializationFreshTransactionsSameID(t *testing.T) {
	a := &tx{rows: []rowScanner{bound(true), sf(func(...any) error { return &pgconn.PgError{Code: "40001"} })}}
	b := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}}
	rv := &resolver{status: M29V2Committed, proof: proof(1, result())}
	r, _ := newRepositoryWithResolver(&bg{ts: []*tx{a, b}}, rv, 2)
	if _, e := r.ProcessPaidReconciliationV2(context.Background(), id(), 1); e != nil {
		t.Fatal(e)
	}
	if a.args[0][0].(pgtype.UUID) != b.args[0][0].(pgtype.UUID) {
		t.Fatal("id changed")
	}
}
func TestCanonicalUUIDCodec(t *testing.T) {
	got := id().pgUUID()
	if !got.Valid || got.Bytes != [16]byte(id()) {
		t.Fatalf("unexpected pg UUID: %#v", got)
	}
	if (RequestID{}).valid() {
		t.Fatal("zero accepted")
	}
}

func TestProofDigestGoldenVector(t *testing.T) {
	p := M29V2Proof{
		RequestID:  RequestID{0x01, 0x8f, 0x12, 0x34, 0x56, 0x78, 0x7a, 0xbc, 0x8d, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab},
		Limit:      100,
		Result:     M29V2Result{Examined: 7, Reconciled: 4, Escalated: 1, Appended: 3, Incidents: 2, Skipped: 1},
		ABIVersion: 2, EvidenceVersion: 1,
	}
	for i := range p.EffectsDigest {
		p.EffectsDigest[i] = byte(i)
	}
	got := computeProofDigest(p)
	const want = "94d73e38039906eb8f3464c6d9a2a04baee2434729511cb012f04f99d5948523"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("proof digest = %x, want %s", got, want)
	}
}

func TestProofDigestRejectsLegacyFieldOrder(t *testing.T) {
	p := proof(1, result())
	valid := p.ProofDigest
	p.ProofDigest = legacyProofDigestVersionsBeforeCounters(*p)
	if p.ProofDigest == valid || validProof(p, id(), 1, result()) {
		t.Fatal("legacy field order accepted")
	}
}

func legacyProofDigestVersionsBeforeCounters(p M29V2Proof) [32]byte {
	var b bytes.Buffer
	field := func(v []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(v)))
		b.Write(n[:])
		b.Write(v)
	}
	field([]byte("W2CPAY_M29_V2_PROOF\x00"))
	field(p.RequestID[:])
	var i4 [4]byte
	binary.BigEndian.PutUint32(i4[:], uint32(p.Limit))
	field(i4[:])
	binary.BigEndian.PutUint32(i4[:], uint32(p.ABIVersion))
	field(i4[:])
	binary.BigEndian.PutUint32(i4[:], uint32(p.EvidenceVersion))
	field(i4[:])
	for _, v := range []int64{p.Result.Examined, p.Result.Reconciled, p.Result.Escalated, p.Result.Appended, p.Result.Incidents, p.Result.Skipped} {
		var i8 [8]byte
		binary.BigEndian.PutUint64(i8[:], uint64(v))
		field(i8[:])
	}
	field(p.EffectsDigest[:])
	return sha256.Sum256(b.Bytes())
}
func TestCommitSuccessAbsentIsContractFailure(t *testing.T) {
	x := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}}
	b := &bg{ts: []*tx{x}}
	r, _ := newRepositoryWithResolver(b, &resolver{status: M29V2Absent}, 2)
	if _, e := r.ProcessPaidReconciliationV2(context.Background(), id(), 1); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
	if b.i != 1 {
		t.Fatal("replayed explicit commit")
	}
}
func TestProofDigestTamperRejected(t *testing.T) {
	p := proof(1, result())
	p.ProofDigest[0] ^= 1
	x := &tx{rows: []rowScanner{bound(true), vals(1, 1, 1, 0, 0, 0)}}
	r, _ := newRepositoryWithResolver(&bg{ts: []*tx{x}}, &resolver{status: M29V2Committed, proof: p}, 1)
	if _, e := r.ProcessPaidReconciliationV2(context.Background(), id(), 1); !errors.Is(e, ErrInvalidContract) {
		t.Fatal(e)
	}
}
