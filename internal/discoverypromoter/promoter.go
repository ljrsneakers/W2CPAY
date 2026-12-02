// Package discoverypromoter schedules database-owned promotion of independently
// corroborated TRON observations into the canonical transaction ledger.
package discoverypromoter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/pkg/secureid"
)

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func validUUID(value string) bool {
	return canonicalUUID.MatchString(value) && value != "00000000-0000-0000-0000-000000000000"
}

var (
	ErrInvalidConfiguration = errors.New("invalid discovery promoter configuration")
	ErrInvalidContract      = errors.New("invalid discovery promoter database contract")
)

type Options struct {
	Interval, RunTimeout, Lease, StaleAfter time.Duration
	Logger                                  *slog.Logger
}

type Snapshot struct {
	LastAttempt, LastSuccess    time.Time
	Status                      string
	Inserted, Existing, Blocked uint64
}

type claim struct {
	ID, AggregationID string
	Generation        int64
	ExpiresAt         time.Time
}

type commitResult struct {
	Status             string
	Inserted, Existing int64
	Through            *int64
}

func validateClaim(c claim, now time.Time) error {
	if !validUUID(c.ID) || !validUUID(c.AggregationID) || c.Generation < 1 || !c.ExpiresAt.After(now) {
		return ErrInvalidContract
	}
	return nil
}

func validateCommitResult(out commitResult) error {
	if out.Inserted < 0 || out.Existing < 0 || out.Inserted > int64(^uint64(0)>>1)-out.Existing {
		return ErrInvalidContract
	}
	switch out.Status {
	case "PROMOTED":
		if out.Through == nil || *out.Through < 0 {
			return ErrInvalidContract
		}
	case "BLOCKED":
		if out.Inserted != 0 || out.Existing != 0 || out.Through != nil {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

type repository interface {
	CheckBoundary(context.Context) error
	Claim(context.Context, string, time.Duration) (*claim, error)
	Commit(context.Context, claim, string) (commitResult, error)
}

type Repository struct{ pool *pgxpool.Pool }

func NewRepository(pool *pgxpool.Pool) (*Repository, error) {
	if pool == nil {
		return nil, ErrInvalidConfiguration
	}
	return &Repository{pool: pool}, nil
}

func (r *Repository) CheckBoundary(ctx context.Context) error {
	if r == nil || r.pool == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	var prepared int
	var sessionUser, currentUser string
	var member bool
	err := r.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text,pg_has_role(session_user,'w2cpay_discovery_promoter','MEMBER')`).Scan(&prepared, &sessionUser, &currentUser, &member)
	if err != nil {
		return fmt.Errorf("check discovery promoter boundary: %w", err)
	}
	if prepared != 0 || sessionUser == "" || sessionUser != currentUser || !member {
		return ErrInvalidContract
	}
	return nil
}

func (r *Repository) Claim(ctx context.Context, owner string, lease time.Duration) (*claim, error) {
	if r == nil || r.pool == nil || ctx == nil || !validUUID(owner) || lease < 5*time.Second || lease > 5*time.Minute || lease%time.Second != 0 {
		return nil, ErrInvalidConfiguration
	}
	rows, err := r.pool.Query(ctx, `SELECT result_promotion_id::text,result_aggregation_id::text,result_lease_generation,result_lease_expires_at FROM chain.claim_tron_discovery_promotion_v1($1::uuid,$2::integer)`, owner, int(lease/time.Second))
	if err != nil {
		return nil, fmt.Errorf("claim discovery promotion: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	var c claim
	if err := rows.Scan(&c.ID, &c.AggregationID, &c.Generation, &c.ExpiresAt); err != nil {
		return nil, fmt.Errorf("scan discovery promotion claim: %w", err)
	}
	if rows.Next() {
		return nil, ErrInvalidContract
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("finish discovery promotion claim: %w", err)
	}
	if err := validateClaim(c, time.Now()); err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *Repository) Commit(ctx context.Context, c claim, owner string) (commitResult, error) {
	if r == nil || r.pool == nil || ctx == nil || !validUUID(owner) || !validUUID(c.ID) || !validUUID(c.AggregationID) || c.Generation < 1 || c.ExpiresAt.IsZero() {
		return commitResult{}, ErrInvalidConfiguration
	}
	var out commitResult
	err := r.pool.QueryRow(ctx, `SELECT result_status,result_inserted_count,result_existing_count,result_promoted_through_block FROM chain.commit_tron_discovery_promotion_v1($1::uuid,$2::uuid,$3::bigint)`, c.ID, owner, c.Generation).Scan(&out.Status, &out.Inserted, &out.Existing, &out.Through)
	if err != nil {
		return commitResult{}, fmt.Errorf("commit discovery promotion: %w", err)
	}
	if err := validateCommitResult(out); err != nil {
		return commitResult{}, err
	}
	return out, nil
}

type Runner struct {
	repo     repository
	options  Options
	owner    string
	initial  chan struct{}
	once     sync.Once
	state    atomic.Uint32
	mu       sync.RWMutex
	snapshot Snapshot
}

func NewRunner(repo repository, options Options) (*Runner, error) {
	if repo == nil || (reflect.ValueOf(repo).Kind() == reflect.Ptr && reflect.ValueOf(repo).IsNil()) || options.Logger == nil || options.Interval < time.Second || options.Interval > time.Minute || options.RunTimeout < 100*time.Millisecond || options.RunTimeout > options.Interval || options.Lease < 5*time.Second || options.Lease > 5*time.Minute || options.Lease%time.Second != 0 || options.StaleAfter < options.Interval+options.RunTimeout {
		return nil, ErrInvalidConfiguration
	}
	owner, err := secureid.New().UUIDv7()
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return &Runner{repo: repo, options: options, owner: owner, initial: make(chan struct{})}, nil
}

func (r *Runner) InitialDone() <-chan struct{} {
	if r == nil {
		return nil
	}
	return r.initial
}
func (r *Runner) Snapshot() Snapshot {
	if r == nil {
		return Snapshot{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snapshot
}
func (r *Runner) Check(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s := r.Snapshot()
	if s.Status == "BLOCKED" {
		return errors.New("discovery promoter has a blocked canonical promotion")
	}
	if s.LastSuccess.IsZero() {
		return errors.New("discovery promoter has not completed successfully")
	}
	age := time.Since(s.LastSuccess)
	if age < 0 || age > r.options.StaleAfter {
		return errors.New("discovery promoter success is stale")
	}
	return nil
}

func (r *Runner) Run(ctx context.Context) error {
	if r == nil || ctx == nil || !r.state.CompareAndSwap(0, 1) {
		return ErrInvalidConfiguration
	}
	defer r.state.Store(2)
	for {
		select {
		case <-ctx.Done():
			r.once.Do(func() { close(r.initial) })
			return nil
		default:
		}
		runCtx, cancel := context.WithTimeout(ctx, r.options.RunTimeout)
		r.mu.Lock()
		r.snapshot.LastAttempt = time.Now().UTC()
		r.mu.Unlock()
		err := r.repo.CheckBoundary(runCtx)
		var result commitResult
		if err == nil {
			var c *claim
			c, err = r.repo.Claim(runCtx, r.owner, r.options.Lease)
			if err == nil && c != nil {
				result, err = r.repo.Commit(runCtx, *c, r.owner)
			}
		}
		cancel()
		if err != nil {
			r.once.Do(func() { close(r.initial) })
			r.options.Logger.Error("discovery promotion cycle failed", slog.String("failure_type", fmt.Sprintf("%T", err)))
			if errors.Is(err, ErrInvalidContract) || errors.Is(err, ErrInvalidConfiguration) {
				return fmt.Errorf("fatal discovery promotion cycle: %w", err)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(r.options.Interval):
			}
			continue
		}
		r.mu.Lock()
		if result.Status == "BLOCKED" {
			r.snapshot.Status = result.Status
			r.snapshot.Blocked++
		} else if r.snapshot.Status != "BLOCKED" {
			r.snapshot.LastSuccess = time.Now().UTC()
			if result.Status != "" {
				r.snapshot.Status = result.Status
			}
			r.snapshot.Inserted += uint64(result.Inserted)
			r.snapshot.Existing += uint64(result.Existing)
		}
		r.mu.Unlock()
		r.once.Do(func() { close(r.initial) })
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(r.options.Interval):
		}
	}
}
