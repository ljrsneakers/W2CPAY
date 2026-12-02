// Package paymentreconcilerv2pg is an intentionally un-wired, fail-closed
// adapter for the future M29 V2 database contract.
package paymentreconcilerv2pg

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	MinBatchSize            = int32(1)
	MaxBatchSize            = int32(100)
	MaxAttempts             = 3
	rollbackTimeout         = 2 * time.Second
	resolverTimeout         = 5 * time.Second
	ExpectedABIVersion      = int32(2)
	ExpectedEvidenceVersion = int32(1)
	functionName            = "payments.process_paid_reconciliation_v2"
	capabilityRole          = "w2cpay_m55_reconciler"
	// Login provisioning is deliberately outside the future migration. This
	// constant is fail-closed until deployment provisions the reviewed login.
	loginRole = "w2cpay_m55_reconciler_login"
)

var (
	ErrInvalidConfiguration = errors.New("invalid M29 V2 configuration")
	ErrInvalidContract      = errors.New("invalid M29 V2 database contract")
	ErrRetryExhausted       = errors.New("M29 V2 serializable retry exhausted")
	ErrCommitOutcomeUnknown = errors.New("M29 V2 commit outcome unknown")
)

const processSQL = `SELECT * FROM payments.process_paid_reconciliation_v2($1::uuid,$2::integer)`

// This catalog/identity assertion runs inside every candidate transaction on
// the same connection immediately before processSQL.
const boundarySQL = `
SELECT current_setting('server_version_num')::integer/10000=16
 AND current_setting('max_prepared_transactions')::integer=0
 AND current_setting('transaction_isolation')='serializable'
 AND session_user='w2cpay_m55_reconciler_login' AND current_user=session_user
 AND current_setting('search_path')='pg_catalog, payments'
 AND EXISTS(SELECT 1 FROM pg_roles l WHERE l.rolname=session_user AND l.rolcanlogin
   AND l.rolinherit AND NOT l.rolsuper AND NOT l.rolcreatedb AND NOT l.rolcreaterole
   AND NOT l.rolreplication AND NOT l.rolbypassrls AND l.rolconnlimit=-1
   AND l.rolvaliduntil='infinity'::timestamptz
   AND l.rolconfig=ARRAY['search_path=pg_catalog, payments']::text[])
 AND EXISTS(SELECT 1 FROM pg_roles c WHERE c.rolname='w2cpay_m55_reconciler'
   AND NOT c.rolcanlogin AND NOT c.rolinherit AND NOT c.rolsuper
   AND NOT c.rolcreatedb AND NOT c.rolcreaterole AND NOT c.rolreplication
   AND NOT c.rolbypassrls AND c.rolconnlimit=-1
   AND c.rolvaliduntil='infinity'::timestamptz
   AND c.rolconfig=ARRAY['search_path=pg_catalog, payments']::text[])
 AND (SELECT count(*) FROM pg_auth_members am JOIN pg_roles c ON c.oid=am.roleid
      JOIN pg_roles l ON l.oid=am.member WHERE l.rolname=session_user)=1
 AND EXISTS(SELECT 1 FROM pg_auth_members am JOIN pg_roles c ON c.oid=am.roleid
      JOIN pg_roles l ON l.oid=am.member WHERE l.rolname=session_user
      AND c.rolname='w2cpay_m55_reconciler' AND NOT am.admin_option
      AND am.inherit_option AND NOT am.set_option)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members am JOIN pg_roles c ON c.oid=am.roleid
      JOIN pg_roles l ON l.oid=am.member
      WHERE (c.rolname='w2cpay_m55_reconciler' OR l.rolname='w2cpay_m55_reconciler')
      AND NOT (l.rolname=session_user AND c.rolname='w2cpay_m55_reconciler'
        AND NOT am.admin_option AND am.inherit_option AND NOT am.set_option))
 AND EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      JOIN pg_roles o ON o.oid=p.proowner
      WHERE p.oid=to_regprocedure('payments.process_paid_reconciliation_v2(uuid,integer)')
      AND n.nspname='payments' AND o.rolname='w2cpay_state_owner'
      AND p.prosecdef AND NOT p.proleakproof AND p.provolatile='v' AND p.proparallel='u'
      AND p.proconfig = ARRAY['search_path=pg_catalog, payments','TimeZone=UTC',
        'DateStyle=ISO, YMD','row_security=on']::text[])
 AND has_function_privilege(session_user,'payments.process_paid_reconciliation_v2(uuid,integer)','EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL
      aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x
      LEFT JOIN pg_roles grantee ON grantee.oid=x.grantee
      WHERE p.oid=to_regprocedure('payments.process_paid_reconciliation_v2(uuid,integer)')
      AND x.privilege_type='EXECUTE' AND (x.grantee=0 OR grantee.rolname<>ALL(ARRAY['w2cpay_m55_reconciler','w2cpay_state_owner'])))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL
      aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x
      JOIN pg_roles grantee ON grantee.oid=x.grantee
      WHERE p.oid=to_regprocedure('payments.process_paid_reconciliation_v2(uuid,integer)')
      AND x.privilege_type='EXECUTE' AND grantee.rolname=ANY(ARRAY[
        'w2cpay_reconciler','w2cpay_api','w2cpay_worker','w2cpay_watcher',
        'w2cpay_matcher','w2cpay_readonly','w2cpay_backup']))`

type M29V2Result struct{ Examined, Reconciled, Escalated, Appended, Incidents, Skipped int64 }
type RequestID [16]byte

func (id RequestID) valid() bool {
	nonzero := false
	for _, b := range id {
		nonzero = nonzero || b != 0
	}
	v := id[6] >> 4
	return nonzero && id[8]&0xc0 == 0x80 && v >= 1 && v <= 8
}
func (id RequestID) pgUUID() pgtype.UUID {
	return pgtype.UUID{Bytes: [16]byte(id), Valid: true}
}

type M29V2ResolutionStatus string

const (
	M29V2Committed M29V2ResolutionStatus = "COMMITTED"
	M29V2Absent    M29V2ResolutionStatus = "ABSENT"
	M29V2Unknown   M29V2ResolutionStatus = "UNKNOWN"
)

type M29V2Proof struct {
	RequestID       RequestID
	Limit           int32
	Result          M29V2Result
	ABIVersion      int32
	EvidenceVersion int32
	EffectsDigest   [32]byte
	ProofDigest     [32]byte
	CommittedAt     time.Time
}
type M29V2Resolution struct {
	Status M29V2ResolutionStatus
	Proof  *M29V2Proof
}

// UnknownCommitResolver must acquire an independent primary connection and
// transaction. Plain absence is insufficient; only a database visibility
// fence may produce ABSENT_AFTER_FENCE.
type UnknownCommitResolver interface {
	Resolve(context.Context, RequestID, int32) (M29V2Resolution, error)
}

func (r M29V2Result) valid(limit int32) bool {
	return r.Examined >= 0 && r.Examined <= int64(limit) && r.Reconciled >= 0 && r.Reconciled <= r.Examined && r.Escalated >= 0 && r.Escalated <= r.Examined && r.Appended >= 0 && r.Appended <= r.Examined && r.Incidents >= 0 && r.Incidents <= r.Examined && r.Skipped >= 0 && r.Skipped <= r.Examined && r.Reconciled == r.Examined-r.Incidents-r.Skipped && r.Escalated == r.Reconciled-r.Appended
}

type M29V2Reconciler interface {
	ProcessPaidReconciliationV2(context.Context, RequestID, int32) (M29V2Result, error)
}
type rowScanner interface{ Scan(...any) error }
type transaction interface {
	QueryRow(context.Context, string, ...any) rowScanner
	Query(context.Context, string, ...any) (rows, error)
	Commit(context.Context) error
	Rollback(context.Context) error
}
type rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}
type beginner interface {
	BeginSerializable(context.Context) (transaction, error)
}
type adapter struct{ p *pgxpool.Pool }

func (a adapter) BeginSerializable(c context.Context) (transaction, error) {
	tx, err := a.p.BeginTx(c, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return nil, err
	}
	return txAdapter{Tx: tx}, nil
}

type txAdapter struct{ pgx.Tx }

func (t txAdapter) QueryRow(c context.Context, q string, a ...any) rowScanner {
	return t.Tx.QueryRow(c, q, a...)
}
func (t txAdapter) Query(c context.Context, q string, a ...any) (rows, error) {
	return t.Tx.Query(c, q, a...)
}

type Repository struct {
	b        beginner
	resolver UnknownCommitResolver
	attempts int
}

func NewRepository(p *pgxpool.Pool, resolver UnknownCommitResolver) (*Repository, error) {
	if p == nil || isNil(resolver) {
		return nil, ErrInvalidConfiguration
	}
	return newRepositoryWithResolver(adapter{p}, resolver, MaxAttempts)
}

type unresolvedResolver struct{}

func (unresolvedResolver) Resolve(context.Context, RequestID, int32) (M29V2Resolution, error) {
	return M29V2Resolution{Status: M29V2Unknown}, nil
}
func newRepository(b beginner, n int) (*Repository, error) {
	return newRepositoryWithResolver(b, unresolvedResolver{}, n)
}
func newRepositoryWithResolver(b beginner, resolver UnknownCommitResolver, n int) (*Repository, error) {
	if isNil(b) || isNil(resolver) || n < 1 || n > MaxAttempts {
		return nil, ErrInvalidConfiguration
	}
	return &Repository{b, resolver, n}, nil
}

func (r *Repository) ProcessPaidReconciliationV2(ctx context.Context, requestID RequestID, limit int32) (M29V2Result, error) {
	if r == nil || isNil(r.b) || ctx == nil || !requestID.valid() || limit < MinBatchSize || limit > MaxBatchSize {
		return M29V2Result{}, ErrInvalidConfiguration
	}
	for attempt := 1; attempt <= r.attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return M29V2Result{}, err
		}
		tx, err := r.b.BeginSerializable(ctx)
		if err != nil {
			return M29V2Result{}, redact("begin", err)
		}
		var ok bool
		if err = tx.QueryRow(ctx, boundarySQL).Scan(&ok); err == nil && !ok {
			err = ErrInvalidContract
		}
		var out M29V2Result
		if err == nil {
			var rs rows
			rs, err = tx.Query(ctx, processSQL, requestID.pgUUID(), limit)
			if err == nil {
				if !rs.Next() {
					if rs.Err() != nil {
						err = rs.Err()
					} else {
						err = ErrInvalidContract
					}
				} else if err = rs.Scan(&out.Examined, &out.Reconciled, &out.Escalated, &out.Appended, &out.Incidents, &out.Skipped); err == nil && rs.Next() {
					err = ErrInvalidContract
				}
				if err == nil && rs.Err() != nil {
					// Preserve a serialization/deadlock abort surfaced while
					// consuming the result stream so the entire transaction is
					// retried. Other row-stream failures remain fail closed.
					err = rs.Err()
				}
				rs.Close()
			}
			if err == nil && !out.valid(limit) {
				err = ErrInvalidContract
			}
		}
		if err != nil {
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
			_ = tx.Rollback(rollbackCtx)
			cancel()
			if ce := ctx.Err(); ce != nil {
				return M29V2Result{}, ce
			}
			if retryAbort(err) {
				if attempt == r.attempts {
					return M29V2Result{}, ErrRetryExhausted
				}
				if waitErr := waitRetry(ctx, attempt); waitErr != nil {
					return M29V2Result{}, waitErr
				}
				continue
			}
			return M29V2Result{}, redact("execute", err)
		}
		commitErr := tx.Commit(ctx)
		commitSucceeded := commitErr == nil
		if commitErr != nil && retryAbort(commitErr) {
			if attempt == r.attempts {
				return M29V2Result{}, ErrRetryExhausted
			}
			if waitErr := waitRetry(ctx, attempt); waitErr != nil {
				return M29V2Result{}, waitErr
			}
			continue
		}
		resolverCtx, cancelResolver := context.WithTimeout(context.WithoutCancel(ctx), resolverTimeout)
		resolution, resolveErr := r.resolver.Resolve(resolverCtx, requestID, limit)
		cancelResolver()
		if resolveErr != nil {
			if errors.Is(resolveErr, ErrInvalidContract) {
				return M29V2Result{}, ErrInvalidContract
			}
			return M29V2Result{}, fmt.Errorf("%w", ErrCommitOutcomeUnknown)
		}
		switch resolution.Status {
		case M29V2Committed:
			if !validProof(resolution.Proof, requestID, limit, out) {
				return M29V2Result{}, ErrInvalidContract
			}
			return resolution.Proof.Result, nil
		case M29V2Absent:
			if resolution.Proof != nil {
				return M29V2Result{}, ErrInvalidContract
			}
			if commitSucceeded {
				return M29V2Result{}, ErrInvalidContract
			}
			if attempt == r.attempts {
				return M29V2Result{}, ErrRetryExhausted
			}
			if e := waitRetry(ctx, attempt); e != nil {
				return M29V2Result{}, e
			}
			continue
		case M29V2Unknown:
			return M29V2Result{}, fmt.Errorf("%w", ErrCommitOutcomeUnknown)
		default:
			return M29V2Result{}, ErrInvalidContract
		}
	}
	return M29V2Result{}, ErrRetryExhausted
}
func validProof(p *M29V2Proof, id RequestID, limit int32, out M29V2Result) bool {
	if p == nil || p.RequestID != id || p.Limit != limit || p.Result != out || !p.Result.valid(limit) || p.ABIVersion != ExpectedABIVersion || p.EvidenceVersion != ExpectedEvidenceVersion || p.CommittedAt.IsZero() || digestZero(p.EffectsDigest) {
		return false
	}
	expected := computeProofDigest(*p)
	return subtle.ConstantTimeCompare(expected[:], p.ProofDigest[:]) == 1
}
func computeProofDigest(p M29V2Proof) [32]byte {
	var b bytes.Buffer
	writeField := func(v []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(v)))
		b.Write(n[:])
		b.Write(v)
	}
	writeField([]byte("W2CPAY_M29_V2_PROOF\x00"))
	writeField(p.RequestID[:])
	var i4 [4]byte
	binary.BigEndian.PutUint32(i4[:], uint32(p.Limit))
	writeField(i4[:])
	for _, v := range []int64{p.Result.Examined, p.Result.Reconciled, p.Result.Escalated, p.Result.Appended, p.Result.Incidents, p.Result.Skipped} {
		var i8 [8]byte
		binary.BigEndian.PutUint64(i8[:], uint64(v))
		writeField(i8[:])
	}
	binary.BigEndian.PutUint32(i4[:], uint32(p.ABIVersion))
	writeField(i4[:])
	binary.BigEndian.PutUint32(i4[:], uint32(p.EvidenceVersion))
	writeField(i4[:])
	writeField(p.EffectsDigest[:])
	return sha256.Sum256(b.Bytes())
}
func digestZero(d [32]byte) bool { var z [32]byte; return d == z }
func waitRetry(ctx context.Context, attempt int) error {
	ceiling := 25 * time.Millisecond * time.Duration(1<<(attempt-1))
	if ceiling > 100*time.Millisecond {
		ceiling = 100 * time.Millisecond
	}
	delay := ceiling / 2
	if n, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(ceiling)+1)); err == nil {
		delay = time.Duration(n.Int64())
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func retryAbort(err error) bool {
	var p *pgconn.PgError
	return errors.As(err, &p) && (p.Code == "40001" || p.Code == "40P01")
}
func redact(op string, err error) error {
	if errors.Is(err, ErrInvalidContract) {
		return err
	}
	return fmt.Errorf("%w: %s", ErrInvalidContract, op)
}
func isNil(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	}
	return false
}
