package finalityattestor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These statements deliberately contain no table DML. session_user is the
// authoritative provider-group identity inside each SECURITY DEFINER function.
const claimSQL = `
SELECT
    result_blockchain_transaction_id::text,
    result_provider_group_id::text,
    result_provider_group_config_version,
    result_trust_domain,
    result_provider_id::text,
    result_provider_config_version,
    result_endpoint_id::text,
    result_endpoint_config_version,
    result_endpoint_url,
    result_connect_timeout_ms,
    result_request_timeout_ms,
    result_max_response_bytes,
    result_max_redirects,
    result_auth_scheme,
    result_credential_secret_ref,
    result_credential_fingerprint_sha256,
    result_policy_version,
    result_attestation_max_age_seconds,
    result_max_future_skew_seconds,
    result_not_found_solidified_margin_blocks,
    result_network,
    result_chain_id,
    result_expected_network_identity,
    result_txid,
    result_event_index,
    result_block_number,
    result_block_hash,
    result_block_timestamp,
    result_token_contract,
    result_token_contract_canonical,
    result_from_address_canonical,
    result_to_address_canonical,
    result_amount_atomic::text,
    result_lease_generation,
    result_lease_expires_at
FROM chain.claim_chain_finality_probes_v1(
    $1::uuid,
    $2::integer,
    $3::integer
)`

const ingestSQL = `
SELECT
    result_status,
    result_attestation_id::text,
    result_event_fingerprint_sha256
FROM chain.ingest_chain_finality_attestation_v1(
    $1::uuid,
    $2::integer,
    $3::uuid,
    $4::bigint,
    $5::varchar,
    $6::varchar,
    $7::varchar,
    $8::bigint,
    $9::varchar,
    $10::bigint,
    $11::varchar,
    $12::bigint,
    $13::varchar,
    $14::timestamptz,
    $15::varchar,
    $16::integer,
    $17::boolean,
    $18::bytea,
    $19::varchar,
    $20::bytea,
    $21::bytea,
    $22::bytea,
    $23::numeric,
    $24::bytea,
    $25::bytea,
    $26::timestamptz
)`

const completeSQL = `
SELECT
    result_status,
    result_probe_status,
    result_consecutive_failures,
    result_next_probe_at
FROM chain.complete_chain_finality_probe_v1(
    $1::uuid,
    $2::integer,
    $3::uuid,
    $4::bigint,
    $5::varchar,
    $6::varchar,
    $7::integer
)`

// This read-only preflight runs before every claim poll. V1 disables two-phase
// commit because prepared transactions can survive credential revocation. The
// identity assertions also ensure a pooled connection did not cross a SET ROLE
// boundary and still inherits the one narrow collector capability.
const boundarySQL = `
SELECT
    current_setting('max_prepared_transactions')::integer,
    session_user::text,
    current_user::text,
    pg_has_role(
        session_user,
        'w2cpay_finality_attestor',
        'MEMBER'
    )`

type postgresRow interface {
	Scan(...any) error
}

type postgresRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type postgresQueryer interface {
	Query(context.Context, string, ...any) (postgresRows, error)
	QueryRow(context.Context, string, ...any) postgresRow
}

type poolQueryer struct {
	pool *pgxpool.Pool
}

func (queryer poolQueryer) Query(
	ctx context.Context,
	query string,
	arguments ...any,
) (postgresRows, error) {
	return queryer.pool.Query(ctx, query, arguments...)
}

func (queryer poolQueryer) QueryRow(
	ctx context.Context,
	query string,
	arguments ...any,
) postgresRow {
	return queryer.pool.QueryRow(ctx, query, arguments...)
}

type PostgresRepository struct {
	queryer postgresQueryer
}

func NewPostgresRepository(
	pool *pgxpool.Pool,
) (*PostgresRepository, error) {
	if pool == nil {
		return nil, ErrInvalidConfiguration
	}
	return newPostgresRepository(poolQueryer{pool: pool})
}

func newPostgresRepository(
	queryer postgresQueryer,
) (*PostgresRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidConfiguration
	}
	return &PostgresRepository{queryer: queryer}, nil
}

func (repository *PostgresRepository) CheckBoundary(
	ctx context.Context,
) error {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil {
		return ErrInvalidConfiguration
	}
	var maxPreparedTransactions int32
	var sessionUser string
	var currentUser string
	var capabilityMember bool
	if err := repository.queryer.QueryRow(
		ctx,
		boundarySQL,
	).Scan(
		&maxPreparedTransactions,
		&sessionUser,
		&currentUser,
		&capabilityMember,
	); err != nil {
		return databaseError(ctx, "check attestor boundary", err)
	}
	if maxPreparedTransactions != 0 ||
		sessionUser == "" ||
		sessionUser != currentUser ||
		!capabilityMember {
		return ErrInvalidContract
	}
	return nil
}

func (repository *PostgresRepository) Claim(
	ctx context.Context,
	leaseOwner string,
	leaseSeconds int,
	limit int,
) ([]Claim, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		!validUUID(leaseOwner) ||
		leaseSeconds < 5 ||
		leaseSeconds > 300 ||
		limit < 1 ||
		limit > 100 {
		return nil, ErrInvalidConfiguration
	}
	rows, err := repository.queryer.Query(
		ctx,
		claimSQL,
		leaseOwner,
		leaseSeconds,
		limit,
	)
	if err != nil {
		return nil, databaseError(ctx, "claim probes", err)
	}
	defer rows.Close()

	claims := make([]Claim, 0, limit)
	for rows.Next() {
		claim, scanErr := scanClaim(rows)
		if scanErr != nil {
			return nil, databaseError(ctx, "scan probe", scanErr)
		}
		claim.LeaseOwner = leaseOwner
		if err := claim.ValidateV1(); err != nil {
			return nil, ErrInvalidContract
		}
		claims = append(claims, claim)
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError(ctx, "read probes", err)
	}
	if len(claims) > limit {
		return nil, ErrInvalidContract
	}
	return claims, nil
}

func scanClaim(row postgresRow) (Claim, error) {
	var claim Claim
	var connectMilliseconds int32
	var requestMilliseconds int32
	var attestationAgeSeconds int32
	var futureSkewSeconds int32
	if err := row.Scan(
		&claim.BlockchainTransactionID,
		&claim.ProviderGroupID,
		&claim.ProviderGroupVersion,
		&claim.TrustDomain,
		&claim.ProviderID,
		&claim.ProviderVersion,
		&claim.EndpointID,
		&claim.EndpointVersion,
		&claim.EndpointURL,
		&connectMilliseconds,
		&requestMilliseconds,
		&claim.MaxResponseBytes,
		&claim.MaxRedirects,
		&claim.AuthScheme,
		&claim.CredentialSecretRef,
		&claim.CredentialFingerprint,
		&claim.PolicyVersion,
		&attestationAgeSeconds,
		&futureSkewSeconds,
		&claim.NotFoundMarginBlocks,
		&claim.Network,
		&claim.ChainID,
		&claim.ExpectedNetworkIdentity,
		&claim.TxID,
		&claim.EventIndex,
		&claim.BlockNumber,
		&claim.BlockHash,
		&claim.BlockTimestamp,
		&claim.TokenContract,
		&claim.TokenContractCanonical,
		&claim.FromAddressCanonical,
		&claim.ToAddressCanonical,
		&claim.AmountAtomic,
		&claim.LeaseGeneration,
		&claim.LeaseExpiresAt,
	); err != nil {
		return Claim{}, err
	}
	claim.ConnectTimeout =
		time.Duration(connectMilliseconds) * time.Millisecond
	claim.RequestTimeout =
		time.Duration(requestMilliseconds) * time.Millisecond
	claim.AttestationMaxAge =
		time.Duration(attestationAgeSeconds) * time.Second
	claim.MaxFutureSkew =
		time.Duration(futureSkewSeconds) * time.Second
	claim.BlockTimestamp = claim.BlockTimestamp.UTC()
	claim.LeaseExpiresAt = claim.LeaseExpiresAt.UTC()
	claim.CredentialFingerprint = append(
		[]byte(nil),
		claim.CredentialFingerprint...,
	)
	claim.TokenContractCanonical = append(
		[]byte(nil),
		claim.TokenContractCanonical...,
	)
	claim.FromAddressCanonical = append(
		[]byte(nil),
		claim.FromAddressCanonical...,
	)
	claim.ToAddressCanonical = append(
		[]byte(nil),
		claim.ToAddressCanonical...,
	)
	return claim, nil
}

func (repository *PostgresRepository) Ingest(
	ctx context.Context,
	claim Claim,
	evidence Evidence,
) (IngestResult, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		claim.ValidateV1() != nil ||
		!evidence.validFor(claim) {
		return IngestResult{}, ErrInvalidConfiguration
	}
	var result IngestResult
	err := repository.queryer.QueryRow(
		ctx,
		ingestSQL,
		claim.BlockchainTransactionID,
		claim.PolicyVersion,
		claim.LeaseOwner,
		claim.LeaseGeneration,
		evidence.ExternalAttestationID,
		evidence.ObservationResult,
		evidence.NetworkIdentity,
		evidence.ProviderHeadNumber,
		evidence.ProviderHeadHash,
		evidence.SolidifiedHeadNumber,
		evidence.SolidifiedHeadHash,
		evidence.TransactionBlockNumber,
		evidence.TransactionBlockHash,
		evidence.BlockTimestamp,
		evidence.TxID,
		evidence.EventIndex,
		evidence.ReceiptSuccess,
		evidence.TransferTopic,
		evidence.TokenContract,
		evidence.TokenContractCanonical,
		evidence.FromAddressCanonical,
		evidence.ToAddressCanonical,
		evidence.AmountAtomic,
		evidence.ReceiptDigestSHA256,
		evidence.RawResponseDigestSHA256,
		evidence.ObservedAt.UTC(),
	).Scan(
		&result.Status,
		&result.AttestationID,
		&result.EventFingerprint,
	)
	if err != nil {
		return IngestResult{}, databaseError(ctx, "ingest attestation", err)
	}
	result.EventFingerprint = append(
		[]byte(nil),
		result.EventFingerprint...,
	)
	if !validIngestResult(result) {
		return IngestResult{}, ErrInvalidContract
	}
	return result, nil
}

func (repository *PostgresRepository) Complete(
	ctx context.Context,
	claim Claim,
	completion Completion,
) (CompleteResult, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		!validUUID(claim.BlockchainTransactionID) ||
		claim.PolicyVersion < 1 ||
		!validUUID(claim.LeaseOwner) ||
		claim.LeaseGeneration < 1 ||
		!validCompletion(completion) {
		return CompleteResult{}, ErrInvalidConfiguration
	}
	var result CompleteResult
	err := repository.queryer.QueryRow(
		ctx,
		completeSQL,
		claim.BlockchainTransactionID,
		claim.PolicyVersion,
		claim.LeaseOwner,
		claim.LeaseGeneration,
		string(completion.Outcome),
		completion.ErrorCode,
		durationMilliseconds(completion.Latency),
	).Scan(
		&result.Status,
		&result.ProbeStatus,
		&result.ConsecutiveFailures,
		&result.NextProbeAt,
	)
	if err != nil {
		return CompleteResult{}, databaseError(ctx, "complete probe", err)
	}
	if !validCompleteResult(result) {
		return CompleteResult{}, ErrInvalidContract
	}
	return result, nil
}

func validIngestResult(result IngestResult) bool {
	switch result.Status {
	case "INGESTED", "REPLAYED":
		return result.AttestationID != nil &&
			validUUID(*result.AttestationID) &&
			len(result.EventFingerprint) == 32 &&
			nonzeroBytes(result.EventFingerprint)
	case "CONFLICT":
		return result.AttestationID != nil &&
			validUUID(*result.AttestationID) &&
			(len(result.EventFingerprint) == 0 ||
				(len(result.EventFingerprint) == 32 &&
					nonzeroBytes(result.EventFingerprint)))
	case "INVALID_ARGUMENT", "STALE_IDENTITY", "NOT_FOUND",
		"STALE_CONFIG", "STALE_LEASE", "STALE_OBSERVATION":
		return result.AttestationID == nil &&
			len(result.EventFingerprint) == 0
	default:
		return false
	}
}

func validCompleteResult(result CompleteResult) bool {
	switch result.Status {
	case "COMPLETED":
		if result.ProbeStatus == nil ||
			result.ConsecutiveFailures == nil ||
			result.NextProbeAt == nil ||
			*result.ConsecutiveFailures < 0 {
			return false
		}
		switch *result.ProbeStatus {
		case "HEALTHY", "DEGRADED", "CIRCUIT_OPEN":
			return true
		default:
			return false
		}
	case "STALE_LEASE":
		return result.ProbeStatus != nil &&
			result.ConsecutiveFailures != nil &&
			*result.ConsecutiveFailures >= 0 &&
			result.NextProbeAt == nil
	case "INVALID_ARGUMENT", "STALE_IDENTITY", "STALE_CONFIG":
		return result.ProbeStatus == nil &&
			result.ConsecutiveFailures == nil &&
			result.NextProbeAt == nil
	case "MISSING_ATTESTATION":
		return result.ProbeStatus != nil &&
			result.ConsecutiveFailures != nil &&
			*result.ConsecutiveFailures >= 0 &&
			result.NextProbeAt == nil
	default:
		return false
	}
}

func databaseError(
	ctx context.Context,
	operation string,
	err error,
) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf(
			"%w: %s returned no row",
			ErrInvalidContract,
			operation,
		)
	}
	// Do not retain driver text: it can contain endpoint or credential data.
	return fmt.Errorf("%w: %s", ErrDatabaseUnavailable, operation)
}
