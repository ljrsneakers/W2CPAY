// Package discoveryaggregator runs the secretless database-owned comparison
// of independently collected TRON observations.
package discoveryaggregator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/pkg/secureid"
)

var (
	ErrInvalidConfiguration = errors.New("invalid discovery aggregator configuration")
	ErrInvalidContract      = errors.New("invalid discovery aggregator database contract")
)

type Options struct {
	Interval   time.Duration
	RunTimeout time.Duration
	Lease      time.Duration
	StaleAfter time.Duration
	Logger     *slog.Logger
}

type Snapshot struct {
	LastAttempt time.Time
	LastSuccess time.Time
	Status      string
	Conflicts   uint64
}

type claim struct {
	ID, AssetID, SourceA, SourceB string
	From, Through, Generation     int64
	ExpiresAt                     time.Time
}

type commitResult struct {
	Status                         string
	Transactions, Reviews, Through int64
}

type Repository struct{ pool *pgxpool.Pool }

type repository interface {
	CheckBoundary(context.Context) error
	Claim(context.Context, string, time.Duration) (*claim, error)
	Commit(context.Context, claim, string) (commitResult, error)
}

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
	err := r.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text,pg_has_role(session_user,'w2cpay_discovery_aggregator','MEMBER')`).Scan(&prepared, &sessionUser, &currentUser, &member)
	if err != nil {
		return fmt.Errorf("check discovery aggregator boundary: %w", err)
	}
	if prepared != 0 || sessionUser == "" || sessionUser != currentUser || !member {
		return ErrInvalidContract
	}
	return nil
}

func (r *Repository) Claim(ctx context.Context, owner string, lease time.Duration) (*claim, error) {
	rows, err := r.pool.Query(ctx, `SELECT result_aggregation_id::text,result_chain_asset_id::text,result_scan_from_block,result_scan_through_block,result_source_a_observation_id::text,result_source_b_observation_id::text,result_lease_generation,result_lease_expires_at FROM chain.claim_tron_discovery_aggregation_v3($1::uuid,$2::integer)`, owner, int(lease/time.Second))
	if err != nil {
		return nil, fmt.Errorf("claim discovery aggregation: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	var c claim
	if err := rows.Scan(&c.ID, &c.AssetID, &c.From, &c.Through, &c.SourceA, &c.SourceB, &c.Generation, &c.ExpiresAt); err != nil {
		return nil, fmt.Errorf("scan discovery aggregation claim: %w", err)
	}
	if rows.Next() || c.ID == "" || c.AssetID == "" || c.SourceA == "" || c.SourceB == "" || c.SourceA == c.SourceB || c.From < 1 || c.Through < c.From || c.Generation < 1 || c.ExpiresAt.IsZero() {
		return nil, ErrInvalidContract
	}
	return &c, nil
}

func (r *Repository) Commit(ctx context.Context, c claim, owner string) (commitResult, error) {
	var out commitResult
	var through *int64
	err := r.pool.QueryRow(ctx, `SELECT result_status,result_transaction_count,result_manual_review_count,result_committed_through_block FROM chain.commit_tron_discovery_aggregation_v3($1::uuid,$2::uuid,$3::bigint)`, c.ID, owner, c.Generation).Scan(&out.Status, &out.Transactions, &out.Reviews, &through)
	if err != nil {
		return commitResult{}, fmt.Errorf("commit discovery aggregation: %w", err)
	}
	if through != nil {
		out.Through = *through
	}
	if (out.Status != "COMMITTED" && out.Status != "CONFLICT") || out.Transactions < 0 || out.Reviews < 0 || (out.Status == "COMMITTED" && (through == nil || out.Through != c.Through)) || (out.Status == "CONFLICT" && (out.Reviews < 1 || through != nil)) {
		return commitResult{}, ErrInvalidContract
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
	if repo == nil || options.Logger == nil || options.Interval < time.Second || options.Interval > time.Minute || options.RunTimeout < 100*time.Millisecond || options.RunTimeout > options.Interval || options.Lease < 5*time.Second || options.Lease > 5*time.Minute || options.StaleAfter < options.Interval+options.RunTimeout {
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
	if s.LastSuccess.IsZero() {
		return errors.New("discovery aggregator has not completed successfully")
	}
	age := time.Since(s.LastSuccess)
	if age < 0 || age > r.options.StaleAfter {
		return errors.New("discovery aggregator success is stale")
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
		now := time.Now().UTC()
		r.mu.Lock()
		r.snapshot.LastAttempt = now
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
			r.options.Logger.Error("discovery aggregation cycle failed", slog.String("failure_type", fmt.Sprintf("%T", err)))
			if errors.Is(err, ErrInvalidContract) || errors.Is(err, ErrInvalidConfiguration) {
				return fmt.Errorf("fatal discovery aggregation cycle: %w", err)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(r.options.Interval):
			}
			continue
		}
		r.mu.Lock()
		r.snapshot.LastSuccess = time.Now().UTC()
		r.snapshot.Status = result.Status
		if result.Status == "CONFLICT" {
			r.snapshot.Conflicts++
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
