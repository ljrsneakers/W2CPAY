package restorecandidate

import (
	"context"
	"errors"
	"time"
)

type Summary struct {
	Disposition                string
	Generation                 int64
	ChangedAt                  time.Time
	SchemaVersion              int64
	SchemaDirty                bool
	MarkerID                   *string
	RestoreRunID               *string
	ObservedRPOSeconds         *int64
	ObservedRTOSeconds         *int64
	ManifestState              *string
	ManifestSHA256             []byte
	Verified                   bool
	Approved                   bool
	ApprovalGeneration         *int64
	UnresolvedActivationImpact int64
	UnassessedRevocations      int64
}

func (client *Client) Summary(ctx context.Context) (Summary, error) {
	if client == nil || client.pool == nil {
		return Summary{}, errors.New("invalid restore evidence client")
	}
	var prepared int
	var session, current, database string
	var allowed, readOnly bool
	if err := client.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text,current_database()::text,pg_has_role(session_user,'w2cpay_restore_exporter','MEMBER'),current_setting('transaction_read_only')='on'`).Scan(&prepared, &session, &current, &database, &allowed, &readOnly); err != nil || !validBoundary(prepared, session, current, database, client.expectedDatabase, allowed) || !readOnly {
		return Summary{}, errors.New("restore evidence capability boundary rejected")
	}
	var result Summary
	var backupID *string
	err := client.pool.QueryRow(ctx, `SELECT result_disposition,result_generation,result_changed_at,result_schema_version,result_schema_dirty,result_marker_id::text,result_restore_run_id::text,result_backup_id,result_observed_rpo_seconds,result_observed_rto_seconds,result_manifest_state,result_manifest_sha256,result_verified,result_approved,result_approval_generation,result_unresolved_activation_impacts,result_unassessed_revocations FROM infra.restore_release_summary_v1()`).Scan(
		&result.Disposition, &result.Generation, &result.ChangedAt, &result.SchemaVersion, &result.SchemaDirty,
		&result.MarkerID, &result.RestoreRunID, &backupID, &result.ObservedRPOSeconds, &result.ObservedRTOSeconds,
		&result.ManifestState, &result.ManifestSHA256, &result.Verified, &result.Approved, &result.ApprovalGeneration,
		&result.UnresolvedActivationImpact, &result.UnassessedRevocations,
	)
	if err != nil || result.Generation < 1 || result.SchemaVersion < 1 || result.ChangedAt.IsZero() || result.UnresolvedActivationImpact < 0 || result.UnassessedRevocations < 0 {
		return Summary{}, errors.New("restore release summary unavailable")
	}
	return result, nil
}
