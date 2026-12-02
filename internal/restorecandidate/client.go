package restorecandidate

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Result struct {
	VerificationID string
	ManifestSHA256 []byte
	SchemaVersion  int64
}

type MarkInput struct {
	RestoreRunID, BackupID, Reason       string
	BackupCompletedAt, RestoreStartedAt  time.Time
	MaximumRPOSeconds, MaximumRTOSeconds int64
	EvidenceSHA256, IdempotencySHA256    []byte
}
type MarkResult struct {
	MarkerID, Disposition string
	Generation            int64
	ManifestSHA256        []byte
}
type ApprovalResult struct {
	ApprovalID, Disposition string
	Generation              int64
}

var safeBackupID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func ValidateMark(input MarkInput) error {
	if input.RestoreRunID == "" || !safeBackupID.MatchString(input.BackupID) || len(input.EvidenceSHA256) != 32 || len(input.IdempotencySHA256) != 32 || input.MaximumRPOSeconds < 1 || input.MaximumRPOSeconds > 2592000 || input.MaximumRTOSeconds < 1 || input.MaximumRTOSeconds > 2592000 || input.BackupCompletedAt.IsZero() || input.RestoreStartedAt.IsZero() || input.RestoreStartedAt.Before(input.BackupCompletedAt) {
		return errors.New("invalid restore marker request")
	}
	if ValidateReason(input.Reason) != nil {
		return errors.New("invalid restore marker request")
	}
	return nil
}

func ValidateReason(value string) error {
	reason := strings.TrimSpace(value)
	if len([]rune(reason)) < 16 || len([]rune(reason)) > 512 || strings.ContainsAny(reason, "\r\n\x00") {
		return errors.New("invalid restore operation reason")
	}
	return nil
}

type Client struct {
	pool             *pgxpool.Pool
	expectedDatabase string
}

var databaseName = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)

func ValidDatabaseName(value string) bool { return databaseName.MatchString(value) }

func OpenVerifier(ctx context.Context, dsn []byte, expectedDatabase string) (*Client, error) {
	return open(ctx, dsn, expectedDatabase, "w2cpay/restore-candidate-verifier")
}

func OpenMarker(ctx context.Context, dsn []byte, expectedDatabase string) (*Client, error) {
	return open(ctx, dsn, expectedDatabase, "w2cpay/restore-candidate-marker")
}

func OpenApprover(ctx context.Context, dsn []byte, expectedDatabase string) (*Client, error) {
	return open(ctx, dsn, expectedDatabase, "w2cpay/restore-candidate-approver")
}

func OpenExporter(ctx context.Context, dsn []byte, expectedDatabase string) (*Client, error) {
	return open(ctx, dsn, expectedDatabase, "w2cpay/release-evidence-exporter")
}

func open(ctx context.Context, dsn []byte, expectedDatabase, applicationName string) (*Client, error) {
	if !databaseName.MatchString(expectedDatabase) {
		return nil, errors.New("invalid expected restore database")
	}
	config, err := pgxpool.ParseConfig(string(dsn))
	if err != nil {
		return nil, errors.New("invalid restore verifier database configuration")
	}
	config.MaxConns = 1
	config.ConnConfig.ConnectTimeout = 5 * time.Second
	config.ConnConfig.RuntimeParams["application_name"] = applicationName
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errors.New("restore verifier database unavailable")
	}
	return &Client{pool: pool, expectedDatabase: expectedDatabase}, nil
}

func (client *Client) Close() {
	if client != nil && client.pool != nil {
		client.pool.Close()
	}
}

func (client *Client) Verify(ctx context.Context, markerID string, evidenceSHA256, idempotencySHA256 []byte) (Result, error) {
	if client == nil || client.pool == nil || len(evidenceSHA256) != 32 || len(idempotencySHA256) != 32 {
		return Result{}, errors.New("invalid restore verification request")
	}
	var prepared int
	var session, current, database string
	var verifier bool
	if err := client.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text,current_database()::text,pg_has_role(session_user,'w2cpay_restore_verifier','MEMBER')`).Scan(&prepared, &session, &current, &database, &verifier); err != nil || !validBoundary(prepared, session, current, database, client.expectedDatabase, verifier) {
		return Result{}, errors.New("restore verifier capability boundary rejected")
	}
	var result Result
	err := client.pool.QueryRow(ctx, `SELECT result_verification_id::text,result_manifest_sha256,result_schema_version FROM infra.verify_restore_candidate_v1($1::uuid,$2::bytea,$3::bytea)`, markerID, evidenceSHA256, idempotencySHA256).Scan(&result.VerificationID, &result.ManifestSHA256, &result.SchemaVersion)
	if err != nil || result.VerificationID == "" || len(result.ManifestSHA256) != 32 || result.SchemaVersion <= 0 {
		return Result{}, errors.New("restore candidate verification failed")
	}
	return result, nil
}

func validBoundary(prepared int, session, current, database, expected string, member bool) bool {
	return prepared == 0 && session != "" && session == current && database == expected && member
}

func (client *Client) boundary(ctx context.Context, role string) error {
	var prepared int
	var session, current, database string
	var member bool
	if err := client.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text,current_database()::text,pg_has_role(session_user,$1,'MEMBER')`, role).Scan(&prepared, &session, &current, &database, &member); err != nil || !validBoundary(prepared, session, current, database, client.expectedDatabase, member) {
		return errors.New("restore capability boundary rejected")
	}
	return nil
}

func (client *Client) Mark(ctx context.Context, input MarkInput) (MarkResult, error) {
	if client == nil || client.pool == nil || ValidateMark(input) != nil {
		return MarkResult{}, errors.New("invalid restore marker request")
	}
	if err := client.boundary(ctx, "w2cpay_restore_marker"); err != nil {
		return MarkResult{}, err
	}
	var result MarkResult
	err := client.pool.QueryRow(ctx, `SELECT result_marker_id::text,result_disposition,result_generation,result_manifest_sha256 FROM infra.mark_restore_candidate_v1($1::uuid,$2::varchar,$3::timestamptz,$4::timestamptz,$5::bigint,$6::bigint,$7::text,$8::bytea,$9::bytea)`, input.RestoreRunID, input.BackupID, input.BackupCompletedAt, input.RestoreStartedAt, input.MaximumRPOSeconds, input.MaximumRTOSeconds, strings.TrimSpace(input.Reason), input.EvidenceSHA256, input.IdempotencySHA256).Scan(&result.MarkerID, &result.Disposition, &result.Generation, &result.ManifestSHA256)
	if err != nil || result.MarkerID == "" || result.Disposition != "RESTORE_CANDIDATE" || result.Generation < 2 || len(result.ManifestSHA256) != 32 {
		return MarkResult{}, errors.New("restore candidate marker failed")
	}
	return result, nil
}

func (client *Client) Approve(ctx context.Context, markerID, verificationID, reason string, evidenceSHA256, idempotencySHA256 []byte) (ApprovalResult, error) {
	reason = strings.TrimSpace(reason)
	if client == nil || client.pool == nil || markerID == "" || verificationID == "" || ValidateReason(reason) != nil || len(evidenceSHA256) != 32 || len(idempotencySHA256) != 32 {
		return ApprovalResult{}, errors.New("invalid restore approval request")
	}
	if err := client.boundary(ctx, "w2cpay_restore_approver"); err != nil {
		return ApprovalResult{}, err
	}
	var result ApprovalResult
	err := client.pool.QueryRow(ctx, `SELECT result_approval_id::text,result_disposition,result_generation FROM infra.approve_restore_candidate_v1($1::uuid,$2::uuid,$3::text,$4::bytea,$5::bytea)`, markerID, verificationID, reason, evidenceSHA256, idempotencySHA256).Scan(&result.ApprovalID, &result.Disposition, &result.Generation)
	if err != nil || result.ApprovalID == "" || result.Disposition != "LIVE" || result.Generation < 2 {
		return ApprovalResult{}, errors.New("restore candidate approval failed")
	}
	return result, nil
}
