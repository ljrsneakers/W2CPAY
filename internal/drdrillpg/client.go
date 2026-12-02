package drdrillpg

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/drdrill"
)

var databaseName = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)

type Client struct {
	pool           *pgxpool.Pool
	expected, role string
}

func open(ctx context.Context, dsn []byte, expected, role, app string, timeout time.Duration) (*Client, error) {
	if !databaseName.MatchString(expected) || timeout < 10*time.Second || timeout > 7200*time.Second {
		return nil, errors.New("invalid expected drill database")
	}
	cfg, err := pgxpool.ParseConfig(string(dsn))
	if err != nil {
		return nil, errors.New("invalid drill database configuration")
	}
	cfg.MaxConns = 1
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.ConnConfig.RuntimeParams["application_name"] = app
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = fmt.Sprintf("%d", timeout.Milliseconds())
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("drill database unavailable")
	}
	return &Client{p, expected, role}, nil
}
func OpenMarker(ctx context.Context, dsn []byte, expected string, timeout time.Duration) (*Client, error) {
	return open(ctx, dsn, expected, "w2cpay_restore_marker", "w2cpay/dr-drill-marker", timeout)
}
func OpenVerifier(ctx context.Context, dsn []byte, expected string, timeout time.Duration) (*Client, error) {
	return open(ctx, dsn, expected, "w2cpay_restore_verifier", "w2cpay/dr-drill-verifier", timeout)
}
func OpenApprover(ctx context.Context, dsn []byte, expected string, timeout time.Duration) (*Client, error) {
	return open(ctx, dsn, expected, "w2cpay_restore_approver", "w2cpay/restore-v2-approver", timeout)
}
func OpenExporter(ctx context.Context, dsn []byte, expected string, timeout time.Duration) (*Client, error) {
	return open(ctx, dsn, expected, "w2cpay_restore_drill_exporter", "w2cpay/dr-drill-exporter", timeout)
}
func OpenRestoreExporter(ctx context.Context, dsn []byte, expected string, timeout time.Duration) (*Client, error) {
	return open(ctx, dsn, expected, "w2cpay_restore_exporter", "w2cpay/restore-v2-exporter", timeout)
}
func (c *Client) Close() {
	if c != nil && c.pool != nil {
		c.pool.Close()
	}
}
func (c *Client) boundary(ctx context.Context, readOnly bool) error {
	var prepared int
	var session, current, database string
	var member, ro bool
	err := c.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text,current_database()::text,pg_has_role(session_user,$1,'MEMBER'),current_setting('transaction_read_only')='on'`, c.role).Scan(&prepared, &session, &current, &database, &member, &ro)
	if err != nil || prepared != 0 || session == "" || session != current || database != c.expected || !member || (readOnly && !ro) {
		return errors.New("drill capability boundary rejected")
	}
	return nil
}

func (c *Client) Mark(ctx context.Context, r drdrill.Request) (drdrill.MarkResult, error) {
	return c.mark(ctx, r, "ISOLATED_DR_DRILL")
}
func (c *Client) MarkProduction(ctx context.Context, r drdrill.Request) (drdrill.MarkResult, error) {
	return c.mark(ctx, r, "PRODUCTION_RESTORE")
}
func (c *Client) mark(ctx context.Context, r drdrill.Request, purpose string) (drdrill.MarkResult, error) {
	if c == nil || c.role != "w2cpay_restore_marker" || drdrill.ValidateMarkRequest(r) != nil {
		return drdrill.MarkResult{}, errors.New("invalid V2 marker request")
	}
	if err := c.boundary(ctx, false); err != nil {
		return drdrill.MarkResult{}, err
	}
	var out drdrill.MarkResult
	err := c.pool.QueryRow(ctx, `SELECT result_run_id::text,result_disposition,result_generation FROM infra.mark_restore_candidate_v2($1::uuid,$2::text,$3::varchar,$4::timestamptz,$5::timestamptz,$6::bigint,$7::bigint,$8::integer,$9::text,$10::bytea,$11::bytea)`, r.DrillID, purpose, r.BackupID, r.BackupCompletedAt, r.RestoreStartedAt, r.MaximumRPOSeconds, r.MaximumRTOSeconds, r.ChunkSize, r.MarkerReason, r.MarkerEvidence[:], r.MarkerIdempotency[:]).Scan(&out.RunID, &out.Disposition, &out.Generation)
	if err != nil || out.RunID == "" || out.Disposition != "RESTORE_CANDIDATE" || out.Generation < 2 {
		return drdrill.MarkResult{}, errors.New("V2 marker failed")
	}
	return out, nil
}

type ApprovalResult struct {
	ApprovalID, Disposition string
	Generation              int64
}

func (c *Client) Approve(ctx context.Context, run, verification, reason string, evidence, idempotency [32]byte) (ApprovalResult, error) {
	if c == nil || c.role != "w2cpay_restore_approver" || run == "" || verification == "" || len([]rune(reason)) < 16 || len([]rune(reason)) > 512 || evidence == ([32]byte{}) || idempotency == ([32]byte{}) {
		return ApprovalResult{}, errors.New("invalid V2 approval")
	}
	if err := c.boundary(ctx, false); err != nil {
		return ApprovalResult{}, err
	}
	var o ApprovalResult
	err := c.pool.QueryRow(ctx, `SELECT result_approval_id::text,result_disposition,result_generation FROM infra.approve_restore_manifest_v2_v1($1::uuid,$2::uuid,$3::text,$4::bytea,$5::bytea)`, run, verification, reason, evidence[:], idempotency[:]).Scan(&o.ApprovalID, &o.Disposition, &o.Generation)
	if err != nil || o.ApprovalID == "" || o.Disposition != "LIVE" || o.Generation < 2 {
		return ApprovalResult{}, errors.New("V2 approval failed")
	}
	return o, nil
}
func (c *Client) StageNext(ctx context.Context, run string, limit int) (drdrill.BuildResult, error) {
	return c.next(ctx, `SELECT result_staged_domains,result_remaining_domains FROM infra.stage_restore_manifest_v2_next_v1($1::uuid,$2::integer)`, run, limit, 24)
}
func (c *Client) BuildNext(ctx context.Context, run string, limit int) (drdrill.BuildResult, error) {
	return c.next(ctx, `SELECT result_built,result_remaining FROM infra.build_restore_manifest_v2_next_v1($1::uuid,$2::integer)`, run, limit, 1000)
}
func (c *Client) next(ctx context.Context, q, run string, limit, max int) (drdrill.BuildResult, error) {
	if c == nil || c.role != "w2cpay_restore_marker" || limit < 1 || limit > max {
		return drdrill.BuildResult{}, errors.New("invalid drill batch")
	}
	if err := c.boundary(ctx, false); err != nil {
		return drdrill.BuildResult{}, err
	}
	var out drdrill.BuildResult
	err := c.pool.QueryRow(ctx, q, run, limit).Scan(&out.Built, &out.Remaining)
	if err != nil || out.Built < 0 || out.Built > limit || out.Remaining < 0 {
		return drdrill.BuildResult{}, errors.New("drill batch failed")
	}
	return out, nil
}
func (c *Client) Finalize(ctx context.Context, run string) (drdrill.FinalizeResult, error) {
	if c == nil || c.role != "w2cpay_restore_marker" {
		return drdrill.FinalizeResult{}, errors.New("invalid drill finalization")
	}
	if err := c.boundary(ctx, false); err != nil {
		return drdrill.FinalizeResult{}, err
	}
	var out drdrill.FinalizeResult
	var digest []byte
	err := c.pool.QueryRow(ctx, `SELECT result_root_id::text,result_root_sha256,result_replayed FROM infra.finalize_restore_manifest_v2_v1($1::uuid)`, run).Scan(&out.RootID, &digest, &out.Replayed)
	if err != nil || out.RootID == "" || len(digest) != 32 {
		return drdrill.FinalizeResult{}, errors.New("drill finalization failed")
	}
	copy(out.RootSHA256[:], digest)
	return out, nil
}
func (c *Client) Verify(ctx context.Context, run string, evidence, idempotency [32]byte) (drdrill.VerifyResult, error) {
	if c == nil || c.role != "w2cpay_restore_verifier" || evidence == ([32]byte{}) || idempotency == ([32]byte{}) {
		return drdrill.VerifyResult{}, errors.New("invalid drill verification")
	}
	if err := c.boundary(ctx, false); err != nil {
		return drdrill.VerifyResult{}, err
	}
	var out drdrill.VerifyResult
	var digest []byte
	err := c.pool.QueryRow(ctx, `SELECT result_verification_id::text,result_root_sha256 FROM infra.verify_restore_manifest_v2_v1($1::uuid,$2::bytea,$3::bytea)`, run, evidence[:], idempotency[:]).Scan(&out.VerificationID, &digest)
	if err != nil || out.VerificationID == "" || len(digest) != 32 {
		return drdrill.VerifyResult{}, errors.New("drill verification failed")
	}
	copy(out.RootSHA256[:], digest)
	return out, nil
}

type Status struct {
	RunID, Purpose, Disposition                                                                       string
	Generation, SchemaVersion, TotalRows, ExpectedChunks, StagedDomains, BuiltChunks, RemainingChunks int64
	SchemaDirty                                                                                       bool
	RootSHA256                                                                                        []byte
	Verified, Approved                                                                                bool
	ManifestState                                                                                     string
	UnresolvedActivationImpacts, UnassessedRevocations                                                int64
	ApprovalGeneration                                                                                *int64
}

func (c *Client) Status(ctx context.Context, run string) (Status, error) {
	return c.status(ctx, run, "ISOLATED_DR_DRILL")
}
func (c *Client) StatusProduction(ctx context.Context, run string) (Status, error) {
	return c.status(ctx, run, "PRODUCTION_RESTORE")
}
func (c *Client) status(ctx context.Context, run, purpose string) (Status, error) {
	if c == nil || (c.role != "w2cpay_restore_drill_exporter" && c.role != "w2cpay_restore_exporter") {
		return Status{}, errors.New("invalid drill status request")
	}
	if err := c.boundary(ctx, true); err != nil {
		return Status{}, err
	}
	var o Status
	err := c.pool.QueryRow(ctx, `SELECT result_run_id::text,result_purpose,result_disposition,result_generation,result_schema_version,result_schema_dirty,result_total_rows,result_expected_chunks,result_staged_domains,result_built_chunks,result_remaining_chunks,result_root_sha256,result_verified,result_approved,result_manifest_state,result_unresolved_activation_impacts,result_unassessed_revocations,result_approval_generation FROM infra.restore_manifest_v2_status_v1($1::uuid)`, run).Scan(&o.RunID, &o.Purpose, &o.Disposition, &o.Generation, &o.SchemaVersion, &o.SchemaDirty, &o.TotalRows, &o.ExpectedChunks, &o.StagedDomains, &o.BuiltChunks, &o.RemainingChunks, &o.RootSHA256, &o.Verified, &o.Approved, &o.ManifestState, &o.UnresolvedActivationImpacts, &o.UnassessedRevocations, &o.ApprovalGeneration)
	if err != nil || o.RunID == "" || o.Purpose != purpose || o.Generation < 2 || o.SchemaVersion != 47 || o.SchemaDirty || o.TotalRows < 0 || o.ExpectedChunks < 0 || o.StagedDomains < 0 || o.BuiltChunks < 0 || o.RemainingChunks < 0 || o.UnresolvedActivationImpacts < 0 || o.UnassessedRevocations < 0 {
		return Status{}, errors.New("unsafe drill status")
	}
	if purpose == "ISOLATED_DR_DRILL" && (o.Disposition != "RESTORE_CANDIDATE" || o.Approved || o.ApprovalGeneration != nil) {
		return Status{}, errors.New("unsafe drill status")
	}
	if purpose == "PRODUCTION_RESTORE" && o.Approved && (o.Disposition != "LIVE" || o.ApprovalGeneration == nil || *o.ApprovalGeneration != o.Generation) {
		return Status{}, errors.New("unsafe production restore status")
	}
	if purpose == "PRODUCTION_RESTORE" && !o.Approved && (o.Disposition != "RESTORE_CANDIDATE" || o.ApprovalGeneration != nil) {
		return Status{}, errors.New("unsafe production restore status")
	}
	return o, nil
}
