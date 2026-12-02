package rateingestor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const claimSQL = `
SELECT
    result_provider_pair_config_id::text,
    result_provider_pair_config_version,
    result_provider_id::text,
    result_provider_config_version,
    result_provider_code,
    result_provider_type,
    result_trust_domain,
    result_provider_metadata,
    result_endpoint_id::text,
    result_endpoint_config_version,
    result_endpoint_code,
    result_endpoint_kind,
    result_endpoint_uri,
    result_auth_scheme,
    result_credential_secret_ref,
    result_credential_fingerprint_sha256,
    result_endpoint_metadata,
    result_rate_pair_id::text,
    result_rate_pair_config_version,
    result_pricing_currency_code,
    result_pricing_currency_kind,
    result_payment_network,
    result_payment_chain_id,
    result_payment_asset,
    result_payment_token_standard,
    result_payment_contract_address,
    result_payment_asset_decimals,
    result_direction,
    result_source_name,
    result_pair_metadata,
    result_poll_interval_seconds,
    result_connect_timeout_ms,
    result_request_timeout_ms,
    result_max_response_bytes,
    result_max_redirects,
    result_max_observation_age_seconds,
    result_max_future_skew_seconds,
    result_max_validity_seconds,
    result_fixed_rate::text,
    result_lease_generation,
    result_lease_expires_at
FROM pricing.claim_due_rate_provider_pairs_v1(
    $1::uuid,
    $2::integer,
    $3::integer
)`

const ingestSQL = `
SELECT
    result_status,
    result_observation_id::text,
    result_replayed,
    result_evidence_sha256
FROM pricing.ingest_exchange_rate_observation_v1(
    $1::uuid,
    $2::integer,
    $3::uuid,
    $4::integer,
    $5::uuid,
    $6::integer,
    $7::uuid,
    $8::bigint,
    $9::varchar,
    $10::numeric,
    $11::timestamptz,
    $12::timestamptz,
    $13::jsonb
)`

const completeSQL = `
SELECT
    result_status,
    result_source_status,
    result_consecutive_failures,
    result_next_poll_at
FROM pricing.complete_rate_provider_poll_v1(
    $1::uuid,
    $2::integer,
    $3::uuid,
    $4::bigint,
    $5::varchar,
    $6::varchar,
    $7::integer,
    $8::integer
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

func (repository *PostgresRepository) Claim(
	ctx context.Context,
	leaseOwner string,
	leaseSeconds int,
	limit int,
) ([]Claim, error) {
	if repository == nil || isNilDependency(repository.queryer) ||
		ctx == nil || !validUUID(leaseOwner) ||
		leaseSeconds < 5 || leaseSeconds > 300 ||
		limit < 1 || limit > 100 {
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
		return nil, databaseError(ctx, "claim rate sources", err)
	}
	defer rows.Close()

	claims := make([]Claim, 0, limit)
	for rows.Next() {
		claim, scanErr := scanClaim(rows)
		if scanErr != nil {
			return nil, databaseError(
				ctx,
				"scan claimed rate source",
				scanErr,
			)
		}
		claim.LeaseOwner = leaseOwner
		claims = append(claims, claim)
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError(ctx, "read claimed rate sources", err)
	}
	if len(claims) > limit {
		return nil, ErrInvalidContract
	}
	return claims, nil
}

func scanClaim(row postgresRow) (Claim, error) {
	var claim Claim
	var providerMetadata []byte
	var endpointMetadata []byte
	var pairMetadata []byte
	var pollSeconds int32
	var connectMilliseconds int32
	var requestMilliseconds int32
	var observationAgeSeconds int32
	var futureSkewSeconds int32
	var validitySeconds int32
	if err := row.Scan(
		&claim.ProviderPairConfigID,
		&claim.ProviderPairConfigVersion,
		&claim.ProviderID,
		&claim.ProviderConfigVersion,
		&claim.ProviderCode,
		&claim.ProviderType,
		&claim.TrustDomain,
		&providerMetadata,
		&claim.EndpointID,
		&claim.EndpointConfigVersion,
		&claim.EndpointCode,
		&claim.EndpointKind,
		&claim.EndpointURI,
		&claim.AuthScheme,
		&claim.CredentialSecretRef,
		&claim.CredentialFingerprint,
		&endpointMetadata,
		&claim.RatePairID,
		&claim.RatePairConfigVersion,
		&claim.PricingCurrencyCode,
		&claim.PricingCurrencyKind,
		&claim.PaymentNetwork,
		&claim.PaymentChainID,
		&claim.PaymentAsset,
		&claim.PaymentTokenStandard,
		&claim.PaymentContractAddress,
		&claim.PaymentAssetDecimals,
		&claim.Direction,
		&claim.SourceName,
		&pairMetadata,
		&pollSeconds,
		&connectMilliseconds,
		&requestMilliseconds,
		&claim.MaxResponseBytes,
		&claim.MaxRedirects,
		&observationAgeSeconds,
		&futureSkewSeconds,
		&validitySeconds,
		&claim.FixedRate,
		&claim.LeaseGeneration,
		&claim.LeaseExpiresAt,
	); err != nil {
		return Claim{}, err
	}
	claim.ProviderMetadata = append([]byte(nil), providerMetadata...)
	claim.EndpointMetadata = append([]byte(nil), endpointMetadata...)
	claim.PairMetadata = append([]byte(nil), pairMetadata...)
	claim.CredentialFingerprint = append(
		[]byte(nil),
		claim.CredentialFingerprint...,
	)
	claim.PollInterval = time.Duration(pollSeconds) * time.Second
	claim.ConnectTimeout = time.Duration(connectMilliseconds) * time.Millisecond
	claim.RequestTimeout = time.Duration(requestMilliseconds) * time.Millisecond
	claim.MaxObservationAge =
		time.Duration(observationAgeSeconds) * time.Second
	claim.MaxFutureSkew = time.Duration(futureSkewSeconds) * time.Second
	claim.MaxValidity = time.Duration(validitySeconds) * time.Second
	claim.LeaseExpiresAt = claim.LeaseExpiresAt.UTC().Round(0)
	return claim, nil
}

func (repository *PostgresRepository) Ingest(
	ctx context.Context,
	claim Claim,
	sample Sample,
) (IngestResult, error) {
	if repository == nil || isNilDependency(repository.queryer) ||
		ctx == nil || !validUUID(claim.ProviderID) ||
		claim.ProviderConfigVersion < 1 ||
		!validUUID(claim.EndpointID) ||
		claim.EndpointConfigVersion < 1 ||
		!validUUID(claim.ProviderPairConfigID) ||
		claim.ProviderPairConfigVersion < 1 ||
		!validUUID(claim.LeaseOwner) ||
		claim.LeaseGeneration < 1 ||
		!sample.valid() {
		return IngestResult{}, ErrInvalidConfiguration
	}
	var result IngestResult
	err := repository.queryer.QueryRow(
		ctx,
		ingestSQL,
		claim.ProviderID,
		claim.ProviderConfigVersion,
		claim.EndpointID,
		claim.EndpointConfigVersion,
		claim.ProviderPairConfigID,
		claim.ProviderPairConfigVersion,
		claim.LeaseOwner,
		claim.LeaseGeneration,
		sample.ExternalObservationID,
		sample.Rate,
		sample.ObservedAt.UTC(),
		sample.ValidUntil.UTC(),
		string(sample.EvidenceJSON),
	).Scan(
		&result.Status,
		&result.ObservationID,
		&result.Replayed,
		&result.EvidenceSHA256,
	)
	if err != nil {
		return IngestResult{}, databaseError(
			ctx,
			"ingest rate observation",
			err,
		)
	}
	if !validIngestResult(result) {
		return IngestResult{}, ErrInvalidContract
	}
	result.EvidenceSHA256 = append([]byte(nil), result.EvidenceSHA256...)
	return result, nil
}

func (repository *PostgresRepository) Complete(
	ctx context.Context,
	claim Claim,
	completion Completion,
) (CompleteResult, error) {
	if repository == nil || isNilDependency(repository.queryer) ||
		ctx == nil || !validUUID(claim.ProviderPairConfigID) ||
		claim.ProviderPairConfigVersion < 1 ||
		!validUUID(claim.LeaseOwner) ||
		claim.LeaseGeneration < 1 ||
		!validCompletion(completion) {
		return CompleteResult{}, ErrInvalidConfiguration
	}
	var result CompleteResult
	err := repository.queryer.QueryRow(
		ctx,
		completeSQL,
		claim.ProviderPairConfigID,
		claim.ProviderPairConfigVersion,
		claim.LeaseOwner,
		claim.LeaseGeneration,
		string(completion.Outcome),
		completion.ErrorCode,
		completion.HTTPStatus,
		durationMilliseconds(completion.Latency),
	).Scan(
		&result.Status,
		&result.SourceStatus,
		&result.ConsecutiveFailures,
		&result.NextPollAt,
	)
	if err != nil {
		return CompleteResult{}, databaseError(
			ctx,
			"complete rate provider poll",
			err,
		)
	}
	if !validCompleteResult(result) {
		return CompleteResult{}, ErrInvalidContract
	}
	return result, nil
}

func validIngestResult(result IngestResult) bool {
	switch result.Status {
	case "INGESTED":
		return result.ObservationID != nil &&
			validUUID(*result.ObservationID) &&
			!result.Replayed &&
			len(result.EvidenceSHA256) == 32
	case "REPLAYED":
		return result.ObservationID != nil &&
			validUUID(*result.ObservationID) &&
			result.Replayed &&
			len(result.EvidenceSHA256) == 32
	case "CONFLICT":
		return (result.ObservationID == nil ||
			validUUID(*result.ObservationID)) &&
			!result.Replayed &&
			len(result.EvidenceSHA256) == 32
	case "INVALID_ARGUMENT":
		return result.ObservationID == nil &&
			!result.Replayed &&
			len(result.EvidenceSHA256) == 0
	case "INELIGIBLE":
		return (result.ObservationID == nil ||
			validUUID(*result.ObservationID)) &&
			!result.Replayed &&
			len(result.EvidenceSHA256) == 32
	case "STALE_LEASE", "STALE":
		return result.ObservationID == nil &&
			!result.Replayed &&
			len(result.EvidenceSHA256) == 32
	default:
		return false
	}
}

func validCompletion(completion Completion) bool {
	if completion.Latency < 0 ||
		completion.Latency > 10*time.Minute {
		return false
	}
	if completion.Outcome == OutcomeSuccess {
		return completion.ErrorCode == nil &&
			(completion.HTTPStatus == nil ||
				(*completion.HTTPStatus >= 200 &&
					*completion.HTTPStatus <= 299))
	}
	if completion.Outcome != OutcomeTransientFailure &&
		completion.Outcome != OutcomePermanentFailure {
		return false
	}
	return completion.ErrorCode != nil &&
		errorCodePattern.MatchString(*completion.ErrorCode) &&
		(completion.HTTPStatus == nil ||
			(*completion.HTTPStatus >= 100 &&
				*completion.HTTPStatus <= 599))
}

func validCompleteResult(result CompleteResult) bool {
	switch result.Status {
	case "COMPLETED":
		if result.SourceStatus == nil ||
			result.ConsecutiveFailures == nil ||
			result.NextPollAt == nil {
			return false
		}
		switch *result.SourceStatus {
		case "HEALTHY", "DEGRADED", "CIRCUIT_OPEN":
			return *result.ConsecutiveFailures >= 0
		default:
			return false
		}
	case "STALE_CONFIG":
		return result.SourceStatus == nil &&
			result.ConsecutiveFailures == nil &&
			result.NextPollAt == nil
	case "STALE_LEASE":
		return result.SourceStatus != nil &&
			result.ConsecutiveFailures != nil &&
			result.NextPollAt == nil
	case "INVALID_ARGUMENT":
		return result.SourceStatus == nil &&
			result.ConsecutiveFailures == nil &&
			result.NextPollAt == nil
	default:
		return false
	}
}

func durationMilliseconds(duration time.Duration) int {
	if duration <= 0 {
		return 0
	}
	milliseconds := (duration + time.Millisecond - 1) / time.Millisecond
	if milliseconds > 600000 {
		return 600000
	}
	return int(milliseconds)
}

func databaseError(
	ctx context.Context,
	operation string,
	err error,
) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %s returned no row", ErrInvalidContract, operation)
	}
	return fmt.Errorf("%w: %s: %w", ErrDatabaseUnavailable, operation, err)
}
