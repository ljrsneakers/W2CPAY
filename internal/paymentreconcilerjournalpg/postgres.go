// Package paymentreconcilerjournalpg is the intentionally unwired PostgreSQL
// client for the frozen M55 M29 V2 durable caller journal ABI.
package paymentreconcilerjournalpg

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	MinLimit                           = int32(1)
	MaxLimit                           = int32(100)
	MinBatch                           = int32(1)
	MaxBatch                           = int32(100)
	MinLease                           = time.Second
	MaxLease                           = 5 * time.Minute
	MaxPromotionReasonBytes            = 256
	TerminalReasonMaxAttemptQuarantine = "MAX_ATTEMPT_QUARANTINE"
)

var (
	ErrInvalidArgument = errors.New("invalid reconciliation journal argument")
	ErrInvalidContract = errors.New("invalid reconciliation journal database contract")
)

const (
	enqueueSQL       = `SELECT * FROM infra.enqueue_paid_reconciliation_request_v2($1::uuid,$2::integer)`
	claimSQL         = `SELECT * FROM infra.claim_paid_reconciliation_requests_v2($1::integer,$2::uuid,$3::interval)`
	heartbeatSQL     = `SELECT * FROM infra.heartbeat_paid_reconciliation_request_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint,$5::interval)`
	markResolvingSQL = `SELECT * FROM infra.mark_paid_reconciliation_resolving_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint)`
	requeueSQL       = `SELECT * FROM infra.requeue_paid_reconciliation_request_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint)`
	completeSQL      = `SELECT * FROM infra.complete_paid_reconciliation_request_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint)`
	terminalizeSQL   = `SELECT * FROM infra.terminalize_paid_reconciliation_request_v2($1::uuid,$2::bigint,$3::bytea,$4::bigint,$5::text)`
	advanceEpochSQL  = `SELECT * FROM infra.advance_paid_reconciliation_primary_epoch_v2($1::bigint,$2::text)`
)

type UUID [16]byte

func (id UUID) valid() bool {
	var nz bool
	for _, b := range id {
		nz = nz || b != 0
	}
	v := id[6] >> 4
	return nz && id[8]&0xc0 == 0x80 && v >= 1 && v <= 8
}
func (id UUID) pg() pgtype.UUID { return pgtype.UUID{Bytes: [16]byte(id), Valid: true} }

type State string

const (
	StatePending   State = "PENDING"
	StateLeased    State = "LEASED"
	StateResolving State = "RESOLVING"
	StateCompleted State = "COMPLETED"
	StateTerminal  State = "TERMINAL"
)

func (s State) valid() bool {
	return s == StatePending || s == StateLeased || s == StateResolving || s == StateCompleted || s == StateTerminal
}

type EnqueueStatus string

const (
	EnqueueStatusEnqueued EnqueueStatus = "ENQUEUED"
	EnqueueStatusReplay   EnqueueStatus = "REPLAY"
)

type EnqueueResult struct {
	RequestID     UUID
	RequestLimit  int32
	JournalState  State
	EnqueueStatus EnqueueStatus
	CreatedAt     time.Time
}

type LeaseToken struct{ bytes [32]byte }

func (t LeaseToken) valid() bool                { var z [32]byte; return t.bytes != z }
func (LeaseToken) String() string               { return "REDACTED" }
func (LeaseToken) GoString() string             { return "REDACTED" }
func (LeaseToken) MarshalJSON() ([]byte, error) { return []byte(`"REDACTED"`), nil }
func (LeaseToken) MarshalText() ([]byte, error) { return []byte("REDACTED"), nil }

// Destroy best-effort clears this in-memory copy. Go does not guarantee that
// compiler/runtime copies or database-driver buffers are erased.
func (t *LeaseToken) Destroy() {
	if t != nil {
		clear(t.bytes[:])
	}
}

type Claim struct {
	RequestID       UUID
	RequestLimit    int32
	JournalState    State
	LeaseOwner      UUID
	LeaseGeneration int64
	LeaseToken      *LeaseToken
	ClusterEpoch    int64
	LeaseExpiresAt  time.Time
	NextAttemptAt   time.Time
	AttemptCount    int32
}

type Fence struct {
	RequestID       UUID
	LeaseGeneration int64
	LeaseToken      *LeaseToken
	ClusterEpoch    int64
}

func (f Fence) valid() bool {
	return f.RequestID.valid() && f.LeaseGeneration > 0 && f.LeaseToken != nil && f.LeaseToken.valid() && f.ClusterEpoch > 0
}

type MutationStatus string

const (
	MutationExtended         MutationStatus = "EXTENDED"
	MutationLostFence        MutationStatus = "LOST_FENCE"
	MutationMarkedResolving  MutationStatus = "MARKED_RESOLVING"
	MutationAlreadyResolving MutationStatus = "ALREADY_RESOLVING"
	MutationRequeued         MutationStatus = "REQUEUED"
	MutationCompleted        MutationStatus = "COMPLETED"
	MutationTerminalized     MutationStatus = "TERMINALIZED"
)

type MutationResult struct {
	RequestID       UUID
	MutationStatus  MutationStatus
	JournalState    *State
	LeaseGeneration *int64
	ClusterEpoch    *int64
	LeaseExpiresAt  *time.Time
	NextAttemptAt   *time.Time
}
type EpochResult struct {
	PreviousEpoch int64
	ClusterEpoch  int64
	AdvancedAt    time.Time
}

type rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}
type database interface {
	Query(context.Context, string, ...any) (rows, error)
}
type poolDatabase struct{ pool *pgxpool.Pool }

func (d poolDatabase) Query(ctx context.Context, sql string, args ...any) (rows, error) {
	return d.pool.Query(ctx, sql, args...)
}

type pgxTxDatabase struct{ tx pgx.Tx }

func (d pgxTxDatabase) Query(ctx context.Context, sql string, args ...any) (rows, error) {
	return d.tx.Query(ctx, sql, args...)
}

var _ database = poolDatabase{}
var _ database = pgxTxDatabase{}

type Repository struct{ db database }
type PromotionRepository struct{ db database }

func New(pool *pgxpool.Pool) (*Repository, error) {
	if pool == nil {
		return nil, ErrInvalidArgument
	}
	return newRepository(poolDatabase{pool: pool})
}
func NewTx(tx pgx.Tx) (*Repository, error) {
	if tx == nil || reflect.ValueOf(tx).Kind() == reflect.Pointer && reflect.ValueOf(tx).IsNil() {
		return nil, ErrInvalidArgument
	}
	return newRepository(pgxTxDatabase{tx: tx})
}
func NewPromotion(pool *pgxpool.Pool) (*PromotionRepository, error) {
	if pool == nil {
		return nil, ErrInvalidArgument
	}
	return newPromotionRepository(poolDatabase{pool: pool})
}
func NewPromotionTx(tx pgx.Tx) (*PromotionRepository, error) {
	if tx == nil || reflect.ValueOf(tx).Kind() == reflect.Pointer && reflect.ValueOf(tx).IsNil() {
		return nil, ErrInvalidArgument
	}
	return newPromotionRepository(pgxTxDatabase{tx: tx})
}
func newRepository(db database) (*Repository, error) {
	if nilDatabase(db) {
		return nil, ErrInvalidArgument
	}
	return &Repository{db: db}, nil
}
func newPromotionRepository(db database) (*PromotionRepository, error) {
	if nilDatabase(db) {
		return nil, ErrInvalidArgument
	}
	return &PromotionRepository{db: db}, nil
}

func (r *Repository) Enqueue(ctx context.Context, id UUID, limit int32) (EnqueueResult, error) {
	if !usable(r, ctx) || !id.valid() || limit < MinLimit || limit > MaxLimit {
		return EnqueueResult{}, ErrInvalidArgument
	}
	rs, err := r.db.Query(ctx, enqueueSQL, id.pg(), limit)
	if err != nil {
		return EnqueueResult{}, err
	}
	defer rs.Close()
	if !rs.Next() {
		return EnqueueResult{}, rowEnd(rs)
	}
	var out EnqueueResult
	var pid pgtype.UUID
	var state, status string
	var created pgtype.Timestamptz
	if err = rs.Scan(&pid, &out.RequestLimit, &state, &status, &created); err != nil {
		return EnqueueResult{}, err
	}
	if rs.Next() {
		return EnqueueResult{}, ErrInvalidContract
	}
	if err = rs.Err(); err != nil {
		return EnqueueResult{}, err
	}
	out.RequestID = UUID(pid.Bytes)
	out.JournalState = State(state)
	out.EnqueueStatus = EnqueueStatus(status)
	out.CreatedAt = created.Time
	if !pid.Valid || out.RequestID != id || out.RequestLimit != limit || !out.JournalState.valid() || (out.EnqueueStatus != EnqueueStatusEnqueued && out.EnqueueStatus != EnqueueStatusReplay) || (out.EnqueueStatus == EnqueueStatusEnqueued && out.JournalState != StatePending) || !created.Valid || created.Time.IsZero() {
		return EnqueueResult{}, ErrInvalidContract
	}
	return out, nil
}

func (r *Repository) Claim(ctx context.Context, batch int32, owner UUID, lease time.Duration) ([]Claim, error) {
	if !usable(r, ctx) || batch < MinBatch || batch > MaxBatch || !owner.valid() || !validLease(lease) {
		return nil, ErrInvalidArgument
	}
	rs, err := r.db.Query(ctx, claimSQL, batch, owner.pg(), interval(lease))
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := make([]Claim, 0)
	seen := map[UUID]struct{}{}
	for rs.Next() {
		if len(out) >= int(batch) {
			destroyClaims(out)
			return nil, ErrInvalidContract
		}
		var c Claim
		var id, who pgtype.UUID
		var state string
		var token []byte
		var exp, next pgtype.Timestamptz
		if err = rs.Scan(&id, &c.RequestLimit, &state, &who, &c.LeaseGeneration, &token, &c.ClusterEpoch, &exp, &next, &c.AttemptCount); err != nil {
			destroyClaims(out)
			return nil, err
		}
		c.RequestID = UUID(id.Bytes)
		c.LeaseOwner = UUID(who.Bytes)
		c.JournalState = State(state)
		c.LeaseExpiresAt = exp.Time
		c.NextAttemptAt = next.Time
		if len(token) != 32 {
			clear(token)
			destroyClaims(out)
			return nil, ErrInvalidContract
		}
		credential := &LeaseToken{}
		copy(credential.bytes[:], token)
		clear(token)
		c.LeaseToken = credential
		if !id.Valid || !c.RequestID.valid() || !who.Valid || c.LeaseOwner != owner || c.RequestLimit < MinLimit || c.RequestLimit > MaxLimit || (c.JournalState != StateLeased && c.JournalState != StateResolving) || c.LeaseGeneration <= 0 || !c.LeaseToken.valid() || c.ClusterEpoch <= 0 || !exp.Valid || exp.Time.IsZero() || !next.Valid || next.Time.IsZero() || c.AttemptCount <= 0 {
			credential.Destroy()
			destroyClaims(out)
			return nil, ErrInvalidContract
		}
		if len(out) > 0 {
			prev := out[len(out)-1]
			// created_at/request_id are not returned by the frozen claim ABI, so
			// their remaining tie-break order must be covered by the future real
			// PostgreSQL integration gate.
			if c.NextAttemptAt.Before(prev.NextAttemptAt) || (c.NextAttemptAt.Equal(prev.NextAttemptAt) && prev.JournalState == StateLeased && c.JournalState == StateResolving) {
				credential.Destroy()
				destroyClaims(out)
				return nil, ErrInvalidContract
			}
		}
		if _, ok := seen[c.RequestID]; ok {
			credential.Destroy()
			destroyClaims(out)
			return nil, ErrInvalidContract
		}
		seen[c.RequestID] = struct{}{}
		out = append(out, c)
	}
	if rs.Err() != nil {
		destroyClaims(out)
		return nil, rs.Err()
	}
	return out, nil
}

func (r *Repository) Heartbeat(ctx context.Context, f Fence, extension time.Duration) (MutationResult, error) {
	if !usable(r, ctx) || !validLease(extension) {
		return MutationResult{}, ErrInvalidArgument
	}
	return r.mutate(ctx, heartbeatSQL, f, []MutationStatus{MutationExtended}, interval(extension))
}
func (r *Repository) MarkResolving(ctx context.Context, f Fence) (MutationResult, error) {
	return r.mutate(ctx, markResolvingSQL, f, []MutationStatus{MutationMarkedResolving, MutationAlreadyResolving})
}
func (r *Repository) Requeue(ctx context.Context, f Fence) (MutationResult, error) {
	return r.mutate(ctx, requeueSQL, f, []MutationStatus{MutationRequeued})
}
func (r *Repository) Complete(ctx context.Context, f Fence) (MutationResult, error) {
	return r.mutate(ctx, completeSQL, f, []MutationStatus{MutationCompleted})
}
func (r *Repository) Terminalize(ctx context.Context, f Fence, reason string) (MutationResult, error) {
	if reason != TerminalReasonMaxAttemptQuarantine {
		return MutationResult{}, ErrInvalidArgument
	}
	return r.mutate(ctx, terminalizeSQL, f, []MutationStatus{MutationTerminalized}, reason)
}

func (r *Repository) mutate(ctx context.Context, sql string, f Fence, allowed []MutationStatus, extra ...any) (MutationResult, error) {
	if !usable(r, ctx) || !f.valid() {
		return MutationResult{}, ErrInvalidArgument
	}
	raw := make([]byte, 32)
	copy(raw, f.LeaseToken.bytes[:])
	defer clear(raw)
	args := []any{f.RequestID.pg(), f.LeaseGeneration, raw, f.ClusterEpoch}
	args = append(args, extra...)
	rs, err := r.db.Query(ctx, sql, args...)
	if err != nil {
		return MutationResult{}, err
	}
	defer rs.Close()
	if !rs.Next() {
		return MutationResult{}, rowEnd(rs)
	}
	var out MutationResult
	var id pgtype.UUID
	var status, state pgtype.Text
	var generation, epoch pgtype.Int8
	var expires, next pgtype.Timestamptz
	if err = rs.Scan(&id, &status, &state, &generation, &epoch, &expires, &next); err != nil {
		return MutationResult{}, err
	}
	if rs.Next() {
		return MutationResult{}, ErrInvalidContract
	}
	if err = rs.Err(); err != nil {
		return MutationResult{}, err
	}
	if !id.Valid || UUID(id.Bytes) != f.RequestID || !status.Valid {
		return MutationResult{}, ErrInvalidContract
	}
	out.RequestID = UUID(id.Bytes)
	out.MutationStatus = MutationStatus(status.String)
	if out.MutationStatus == MutationLostFence {
		if state.Valid || generation.Valid || epoch.Valid || expires.Valid || next.Valid {
			return MutationResult{}, ErrInvalidContract
		}
		return out, nil
	}
	var ok bool
	for _, s := range allowed {
		ok = ok || s == out.MutationStatus
	}
	if !ok || !state.Valid || !generation.Valid || !epoch.Valid {
		return MutationResult{}, ErrInvalidContract
	}
	s := State(state.String)
	g, e := generation.Int64, epoch.Int64
	out.JournalState = &s
	out.LeaseGeneration = &g
	out.ClusterEpoch = &e
	if !s.valid() || g != f.LeaseGeneration || e != f.ClusterEpoch {
		return MutationResult{}, ErrInvalidContract
	}
	if expires.Valid {
		v := expires.Time
		out.LeaseExpiresAt = &v
	}
	if next.Valid {
		v := next.Time
		out.NextAttemptAt = &v
	}
	if !validMutationPattern(out) {
		return MutationResult{}, ErrInvalidContract
	}
	return out, nil
}

func (r *PromotionRepository) AdvancePrimaryEpoch(ctx context.Context, expected int64, reason string) (EpochResult, error) {
	if r == nil || ctx == nil || nilDatabase(r.db) || expected <= 0 || expected == math.MaxInt64 || strings.TrimSpace(reason) == "" || len(reason) > MaxPromotionReasonBytes {
		return EpochResult{}, ErrInvalidArgument
	}
	rs, err := r.db.Query(ctx, advanceEpochSQL, expected, reason)
	if err != nil {
		return EpochResult{}, err
	}
	defer rs.Close()
	if !rs.Next() {
		return EpochResult{}, rowEnd(rs)
	}
	var out EpochResult
	var at pgtype.Timestamptz
	if err = rs.Scan(&out.PreviousEpoch, &out.ClusterEpoch, &at); err != nil {
		return EpochResult{}, err
	}
	if rs.Next() {
		return EpochResult{}, ErrInvalidContract
	}
	if err = rs.Err(); err != nil {
		return EpochResult{}, err
	}
	out.AdvancedAt = at.Time
	if out.PreviousEpoch <= 0 || out.ClusterEpoch <= 0 || out.PreviousEpoch != expected || out.ClusterEpoch != expected+1 || !at.Valid || at.Time.IsZero() {
		return EpochResult{}, ErrInvalidContract
	}
	return out, nil
}

func validMutationPattern(m MutationResult) bool {
	s := *m.JournalState
	switch m.MutationStatus {
	case MutationExtended:
		return (s == StateLeased || s == StateResolving) && m.LeaseExpiresAt != nil && m.NextAttemptAt == nil
	case MutationMarkedResolving, MutationAlreadyResolving:
		return s == StateResolving && m.LeaseExpiresAt != nil && m.NextAttemptAt == nil
	case MutationRequeued:
		return s == StatePending && m.LeaseExpiresAt == nil && m.NextAttemptAt != nil
	case MutationCompleted:
		return s == StateCompleted && m.LeaseExpiresAt == nil && m.NextAttemptAt == nil
	case MutationTerminalized:
		return s == StateTerminal && m.LeaseExpiresAt == nil && m.NextAttemptAt == nil
	}
	return false
}
func validLease(d time.Duration) bool {
	return d >= MinLease && d <= MaxLease && d%time.Microsecond == 0
}
func interval(d time.Duration) pgtype.Interval {
	return pgtype.Interval{Microseconds: d.Microseconds(), Valid: true}
}
func rowEnd(rs rows) error {
	if err := rs.Err(); err != nil {
		return err
	}
	return ErrInvalidContract
}
func nilDatabase(db database) bool {
	if db == nil {
		return true
	}
	v := reflect.ValueOf(db)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}
func usable(r *Repository, ctx context.Context) bool {
	return r != nil && ctx != nil && !nilDatabase(r.db)
}
func destroyClaims(v []Claim) {
	for i := range v {
		v[i].LeaseToken.Destroy()
	}
}
