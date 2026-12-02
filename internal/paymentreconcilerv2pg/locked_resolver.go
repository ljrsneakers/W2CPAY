package paymentreconcilerv2pg

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	lockResolverSQL         = `SELECT payments.lock_paid_reconciliation_request_v2($1::uuid)`
	resolveSQL              = `SELECT * FROM payments.resolve_paid_reconciliation_v2($1::uuid)`
	resolverRollbackTimeout = 2 * time.Second
)

type resolverRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}
type resolverTx interface {
	Exec(context.Context, string, ...any) (pgconnCommandTag, error)
	Query(context.Context, string, ...any) (resolverRows, error)
	Commit(context.Context) error
	Rollback(context.Context) error
}
type pgconnCommandTag interface{}
type resolverConn interface {
	BeginReadCommittedReadOnly(context.Context) (resolverTx, error)
	Release()
}
type resolverBackend interface {
	Acquire(context.Context) (resolverConn, error)
}

type poolResolverBackend struct{ pool *pgxpool.Pool }

func (p poolResolverBackend) Acquire(ctx context.Context) (resolverConn, error) {
	c, e := p.pool.Acquire(ctx)
	if e != nil {
		return nil, e
	}
	return pooledResolverConn{Conn: c}, nil
}

type pooledResolverConn struct{ *pgxpool.Conn }

func (c pooledResolverConn) BeginReadCommittedReadOnly(ctx context.Context) (resolverTx, error) {
	tx, e := c.Conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if e != nil {
		return nil, e
	}
	return pgxResolverTx{Tx: tx}, nil
}

type pgxResolverTx struct{ pgx.Tx }

func (t pgxResolverTx) Exec(ctx context.Context, q string, a ...any) (pgconnCommandTag, error) {
	return t.Tx.Exec(ctx, q, a...)
}
func (t pgxResolverTx) Query(ctx context.Context, q string, a ...any) (resolverRows, error) {
	return t.Tx.Query(ctx, q, a...)
}

type LockedResolver struct {
	backend             resolverBackend
	lockSQL, resolveSQL string
}

func NewLockedResolver(pool *pgxpool.Pool) (*LockedResolver, error) {
	if pool == nil {
		return nil, ErrInvalidConfiguration
	}
	return newLockedResolver(poolResolverBackend{pool})
}
func newLockedResolver(b resolverBackend) (*LockedResolver, error) {
	return newLockedResolverSQL(b, lockResolverSQL, resolveSQL)
}
func newLockedResolverSQL(b resolverBackend, lockSQL, resolveSQL string) (*LockedResolver, error) {
	if isNil(b) || lockSQL == "" || resolveSQL == "" {
		return nil, ErrInvalidConfiguration
	}
	return &LockedResolver{backend: b, lockSQL: lockSQL, resolveSQL: resolveSQL}, nil
}

func (r *LockedResolver) Resolve(ctx context.Context, id RequestID, limit int32) (resolution M29V2Resolution, retErr error) {
	if r == nil || isNil(r.backend) || ctx == nil || !id.valid() || limit < MinBatchSize || limit > MaxBatchSize {
		return M29V2Resolution{}, ErrInvalidConfiguration
	}
	c, e := r.backend.Acquire(ctx)
	if e != nil {
		return M29V2Resolution{}, resolverFailure("acquire", e)
	}
	defer c.Release()
	tx, e := c.BeginReadCommittedReadOnly(ctx)
	if e != nil {
		return M29V2Resolution{}, resolverFailure("begin", e)
	}
	committed := false
	defer func() {
		if !committed {
			rc, cn := context.WithTimeout(context.Background(), resolverRollbackTimeout)
			if rollbackErr := tx.Rollback(rc); rollbackErr != nil && !errors.Is(retErr, context.Canceled) && !errors.Is(retErr, context.DeadlineExceeded) {
				resolution = M29V2Resolution{}
				retErr = resolverFailure("rollback", rollbackErr)
			}
			cn()
		}
	}()
	if _, e = tx.Exec(ctx, r.lockSQL, id.pgUUID()); e != nil {
		return M29V2Resolution{}, resolverFailure("lock", e)
	}
	rs, e := tx.Query(ctx, r.resolveSQL, id.pgUUID())
	if e != nil {
		return M29V2Resolution{}, resolverFailure("query", e)
	}
	defer rs.Close()
	if !rs.Next() {
		if rs.Err() != nil {
			return M29V2Resolution{}, resolverFailure("rows", rs.Err())
		}
		return M29V2Resolution{}, ErrInvalidContract
	}
	var status pgtype.Text
	var rid pgtype.UUID
	var requestLimit pgtype.Int4
	var counters [6]pgtype.Int8
	var abi, evidence pgtype.Int4
	var effects, digest []byte
	defer func() {
		clear(effects)
		clear(digest)
	}()
	var at pgtype.Timestamptz
	if e = rs.Scan(&status, &rid, &requestLimit, &counters[0], &counters[1], &counters[2], &counters[3], &counters[4], &counters[5], &abi, &evidence, &effects, &digest, &at); e != nil {
		return M29V2Resolution{}, resolverContractFailure(e)
	}
	if rs.Next() {
		return M29V2Resolution{}, ErrInvalidContract
	}
	if e = rs.Err(); e != nil {
		return M29V2Resolution{}, resolverFailure("rows", e)
	}
	// Release the server-side result before COMMIT. This is deliberately
	// explicit: the deferred Close remains only as a safety net for early exits.
	rs.Close()
	resolution, e = decodeResolution(status, rid, requestLimit, counters, abi, evidence, effects, digest, at, id, limit)
	if e != nil {
		return M29V2Resolution{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return M29V2Resolution{}, resolverFailure("commit", e)
	}
	committed = true
	return resolution, nil
}

func decodeResolution(status pgtype.Text, rid pgtype.UUID, limit pgtype.Int4, c [6]pgtype.Int8, abi, evidence pgtype.Int4, effects, digest []byte, at pgtype.Timestamptz, wantID RequestID, wantLimit int32) (M29V2Resolution, error) {
	if !status.Valid || !rid.Valid || RequestID(rid.Bytes) != wantID {
		return M29V2Resolution{}, ErrInvalidContract
	}
	if status.String == string(M29V2Absent) {
		if limit.Valid || abi.Valid || evidence.Valid || at.Valid || effects != nil || digest != nil {
			return M29V2Resolution{}, ErrInvalidContract
		}
		for i := range c {
			if c[i].Valid {
				return M29V2Resolution{}, ErrInvalidContract
			}
		}
		return M29V2Resolution{Status: M29V2Absent}, nil
	}
	if status.String != string(M29V2Committed) || !limit.Valid || limit.Int32 != wantLimit || !abi.Valid || !evidence.Valid || !at.Valid || at.Time.IsZero() || len(effects) != 32 || len(digest) != 32 {
		return M29V2Resolution{}, ErrInvalidContract
	}
	for i := range c {
		if !c[i].Valid {
			return M29V2Resolution{}, ErrInvalidContract
		}
	}
	p := &M29V2Proof{RequestID: wantID, Limit: limit.Int32, Result: M29V2Result{c[0].Int64, c[1].Int64, c[2].Int64, c[3].Int64, c[4].Int64, c[5].Int64}, ABIVersion: abi.Int32, EvidenceVersion: evidence.Int32, CommittedAt: at.Time}
	copy(p.EffectsDigest[:], effects)
	copy(p.ProofDigest[:], digest)
	if !validProof(p, wantID, wantLimit, p.Result) {
		return M29V2Resolution{}, ErrInvalidContract
	}
	return M29V2Resolution{Status: M29V2Committed, Proof: p}, nil
}
func resolverFailure(stage string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "22023", "42501", "55000":
			return ErrInvalidContract
		}
		if strings.HasPrefix(pe.Code, "08") || strings.HasPrefix(pe.Code, "53") || strings.HasPrefix(pe.Code, "57P0") || pe.Code == "40001" || pe.Code == "40P01" || pe.Code == "57014" {
			return errors.New("locked resolver transport failure: " + stage)
		}
		return ErrInvalidContract
	}
	return errors.New("locked resolver transport failure: " + stage)
}

func resolverContractFailure(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || pgconn.SafeToRetry(err) {
		return resolverFailure("scan", err)
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return resolverFailure("scan", err)
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return resolverFailure("scan", err)
	}
	return ErrInvalidContract
}
