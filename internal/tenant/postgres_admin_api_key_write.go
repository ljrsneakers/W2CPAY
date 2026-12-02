package tenant

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type PostgresAdminAPIKeyWriteRepository struct {
	queryer adminWriteRowQuerier
}

func NewPostgresAdminAPIKeyWriteRepository(
	queryer adminWriteRowQuerier,
) (*PostgresAdminAPIKeyWriteRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidAdminAPIKeyWriteRepositoryConfig
	}
	return &PostgresAdminAPIKeyWriteRepository{queryer: queryer}, nil
}

func (repository *PostgresAdminAPIKeyWriteRepository) ResolveAPIKeyParent(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	storeNo string,
) (AdminAPIKeyParent, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return AdminAPIKeyParent{}, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) && validateStoreNo(storeNo),
		1,
	); err != nil {
		return AdminAPIKeyParent{}, err
	}

	var parent AdminAPIKeyParent
	err := repository.queryer.QueryRow(ctx, `
		SELECT
			merchant.id::text,
			store.id::text,
			merchant.merchant_no,
			store.store_no,
			merchant.status,
			store.status
		FROM merchant.merchants AS merchant
		JOIN merchant.stores AS store
		  ON store.merchant_id = merchant.id
		WHERE merchant.merchant_no = $3::text
		  AND store.store_no = $4::text
		  AND ($1::boolean OR merchant.id = ANY(($2::text[])::uuid[]))
	`,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		storeNo,
	).Scan(
		&parent.MerchantID,
		&parent.StoreID,
		&parent.MerchantNo,
		&parent.StoreNo,
		&parent.MerchantStatus,
		&parent.StoreStatus,
	)
	if err != nil {
		return AdminAPIKeyParent{}, postgresReadError(ctx, err)
	}
	if !validAdminAPIKeyParent(parent) ||
		parent.MerchantNo != merchantNo ||
		parent.StoreNo != storeNo {
		return AdminAPIKeyParent{}, ErrUnavailable
	}
	return parent, nil
}

func (repository *PostgresAdminAPIKeyWriteRepository) CreateAPIKey(
	ctx context.Context,
	command CreateAdminAPIKeyRepositoryCommand,
) (CreateAdminAPIKeyRepositoryResult, error) {
	if !usablePostgresAdminAPIKeyWriteRepository(repository, ctx) ||
		!validCreateAdminAPIKeyRepositoryCommand(command) {
		return CreateAdminAPIKeyRepositoryResult{},
			ErrInvalidAdminAPIKeyWriteCommand
	}

	var (
		result       CreateAdminAPIKeyRepositoryResult
		hasCreatedAt bool
		hasUpdatedAt bool
	)
	err := repository.queryer.QueryRow(ctx, `
		SELECT
			result.result_status,
			COALESCE(result.result_replayed, false),
			COALESCE(result.result_issuance_id::text, ''),
			COALESCE(result.result_merchant_no, ''),
			COALESCE(result.result_store_no, ''),
			COALESCE(result.result_key_id, ''),
			COALESCE(result.result_secret_fingerprint, ''),
			COALESCE(result.result_permissions, '{}'::text[]),
			COALESCE(result.result_allowed_ips::text[], '{}'::text[]),
			COALESCE(result.result_api_key_status, ''),
			COALESCE(result.result_version, 0),
			result.result_expires_at,
			result.result_last_used_at,
			result.result_revoked_at,
			COALESCE(result.result_created_at, 'epoch'::timestamptz),
			COALESCE(result.result_updated_at, 'epoch'::timestamptz),
			result.result_created_at IS NOT NULL,
			result.result_updated_at IS NOT NULL
		FROM merchant.create_admin_api_key(
			$1::uuid, $2::uuid, $3::bytea, $4::bytea,
			$5::bytea, $6::bytea, $7::varchar, $8::varchar,
			$9::uuid, $10::uuid, $11::uuid, $12::uuid,
			$13::varchar, $14::bytea, $15::bytea, $16::integer,
			$17::integer, $18::bytea, $19::char(16), $20::text[],
			$21::cidr[], $22::timestamptz, $23::text, $24::inet,
			$25::varchar, $26::varchar
		) AS result
	`,
		command.UserID,
		command.SessionID,
		command.StepUpProofHash[:],
		command.StepUpBindingHash[:],
		command.RawBodyHash[:],
		command.IdempotencyKeyHash[:],
		command.MerchantNo,
		command.StoreNo,
		command.MerchantID,
		command.StoreID,
		command.APIKeyID,
		command.IssuanceID,
		command.KeyID,
		command.SecretCiphertext,
		command.SecretNonce,
		command.EnvelopeVersion,
		command.SecretKeyVersion,
		command.SecretHash,
		command.SecretFingerprint,
		append([]string(nil), command.Permissions...),
		append([]string(nil), command.AllowedIPs...),
		command.ExpiresAt,
		command.Reason,
		command.ClientIP.String(),
		command.UserAgent,
		command.RequestID,
	).Scan(
		&result.Status,
		&result.Replayed,
		&result.IssuanceID,
		&result.APIKey.MerchantNo,
		&result.APIKey.StoreNo,
		&result.APIKey.KeyID,
		&result.APIKey.SecretFingerprint,
		&result.APIKey.Permissions,
		&result.APIKey.AllowedIPs,
		&result.APIKey.Status,
		&result.APIKey.Version,
		&result.APIKey.ExpiresAt,
		&result.APIKey.LastUsedAt,
		&result.APIKey.RevokedAt,
		&result.APIKey.CreatedAt,
		&result.APIKey.UpdatedAt,
		&hasCreatedAt,
		&hasUpdatedAt,
	)
	if err != nil {
		return CreateAdminAPIKeyRepositoryResult{},
			postgresAdminAPIKeyWriteError(ctx, err)
	}
	if err := mapPostgresAdminAPIKeyCreateStatus(
		result.Status,
		result.Replayed,
	); err != nil {
		return CreateAdminAPIKeyRepositoryResult{}, err
	}
	normalizeAdminWriteTime(&result.APIKey.CreatedAt, hasCreatedAt)
	normalizeAdminWriteTime(&result.APIKey.UpdatedAt, hasUpdatedAt)
	normalizeAdminAPIKeyOptionalTimes(&result.APIKey)
	if !hasCreatedAt || !hasUpdatedAt ||
		!validCreatedAdminAPIKeyResult(
			result,
			command.CreateAdminAPIKeyCommand,
			command.KeyID,
			command.SecretFingerprint,
		) {
		return CreateAdminAPIKeyRepositoryResult{}, ErrUnavailable
	}
	result.APIKey = cloneAPIKey(result.APIKey)
	return result, nil
}

func (repository *PostgresAdminAPIKeyWriteRepository) RevokeAPIKey(
	ctx context.Context,
	command RevokeAdminAPIKeyCommand,
) (RevokeAdminAPIKeyResult, error) {
	if !usablePostgresAdminAPIKeyWriteRepository(repository, ctx) ||
		!validRevokeAdminAPIKeyCommand(command) {
		return RevokeAdminAPIKeyResult{}, ErrInvalidAdminAPIKeyWriteCommand
	}

	var (
		status       string
		result       RevokeAdminAPIKeyResult
		hasCreatedAt bool
		hasUpdatedAt bool
	)
	err := repository.queryer.QueryRow(ctx, `
		SELECT
			result.result_status,
			COALESCE(result.result_replayed, false),
			COALESCE(result.result_merchant_no, ''),
			COALESCE(result.result_store_no, ''),
			COALESCE(result.result_key_id, ''),
			COALESCE(result.result_secret_fingerprint, ''),
			COALESCE(result.result_permissions, '{}'::text[]),
			COALESCE(result.result_allowed_ips::text[], '{}'::text[]),
			COALESCE(result.result_api_key_status, ''),
			COALESCE(result.result_version, 0),
			result.result_expires_at,
			result.result_last_used_at,
			result.result_revoked_at,
			COALESCE(result.result_created_at, 'epoch'::timestamptz),
			COALESCE(result.result_updated_at, 'epoch'::timestamptz),
			result.result_created_at IS NOT NULL,
			result.result_updated_at IS NOT NULL
		FROM merchant.revoke_admin_api_key(
			$1::uuid, $2::uuid, $3::bytea, $4::bytea,
			$5::bytea, $6::bytea, $7::varchar, $8::varchar,
			$9::varchar, $10::bigint, $11::text, $12::inet,
			$13::varchar, $14::varchar
		) AS result
	`,
		command.UserID,
		command.SessionID,
		command.StepUpProofHash[:],
		command.StepUpBindingHash[:],
		command.RawBodyHash[:],
		command.IdempotencyKeyHash[:],
		command.MerchantNo,
		command.StoreNo,
		command.KeyID,
		command.ExpectedVersion,
		command.Reason,
		command.ClientIP.String(),
		command.UserAgent,
		command.RequestID,
	).Scan(
		&status,
		&result.Replayed,
		&result.APIKey.MerchantNo,
		&result.APIKey.StoreNo,
		&result.APIKey.KeyID,
		&result.APIKey.SecretFingerprint,
		&result.APIKey.Permissions,
		&result.APIKey.AllowedIPs,
		&result.APIKey.Status,
		&result.APIKey.Version,
		&result.APIKey.ExpiresAt,
		&result.APIKey.LastUsedAt,
		&result.APIKey.RevokedAt,
		&result.APIKey.CreatedAt,
		&result.APIKey.UpdatedAt,
		&hasCreatedAt,
		&hasUpdatedAt,
	)
	if err != nil {
		return RevokeAdminAPIKeyResult{},
			postgresAdminAPIKeyWriteError(ctx, err)
	}
	if err := mapPostgresAdminAPIKeyRevokeStatus(
		status,
		result.Replayed,
	); err != nil {
		return RevokeAdminAPIKeyResult{}, err
	}
	normalizeAdminWriteTime(&result.APIKey.CreatedAt, hasCreatedAt)
	normalizeAdminWriteTime(&result.APIKey.UpdatedAt, hasUpdatedAt)
	normalizeAdminAPIKeyOptionalTimes(&result.APIKey)
	if !hasCreatedAt || !hasUpdatedAt ||
		!validAPIKeyMetadata(result.APIKey) ||
		result.APIKey.MerchantNo != command.MerchantNo ||
		result.APIKey.StoreNo != command.StoreNo ||
		result.APIKey.KeyID != command.KeyID ||
		result.APIKey.Status != "REVOKED" ||
		result.APIKey.Version != command.ExpectedVersion+1 {
		return RevokeAdminAPIKeyResult{}, ErrUnavailable
	}
	result.APIKey = cloneAPIKey(result.APIKey)
	return result, nil
}

func mapPostgresAdminAPIKeyCreateStatus(
	status string,
	replayed bool,
) error {
	switch status {
	case "CREATED":
		if replayed {
			return ErrUnavailable
		}
		return nil
	case "REPLAYED":
		if !replayed {
			return ErrUnavailable
		}
		return nil
	case "INVALID_INPUT":
		return ErrInvalidRequest
	case "FORBIDDEN", "REJECTED":
		return ErrForbidden
	case "NOT_FOUND":
		return ErrNotFound
	case "STEP_UP_REJECTED":
		return ErrAdminWriteStepUpRejected
	case "IDEMPOTENCY_CONFLICT":
		return ErrAdminWriteIdempotencyConflict
	case "PARENT_INACTIVE":
		return ErrAdminAPIKeyParentInactive
	case "KEY_MATERIAL_CONFLICT":
		return ErrAdminAPIKeyMaterialConflict
	case "CONFLICT", "KEY_ID_CONFLICT":
		return ErrAdminWriteConflict
	default:
		return ErrUnavailable
	}
}

func mapPostgresAdminAPIKeyRevokeStatus(
	status string,
	replayed bool,
) error {
	switch status {
	case "REVOKED":
		if replayed {
			return ErrUnavailable
		}
		return nil
	case "REPLAYED":
		if !replayed {
			return ErrUnavailable
		}
		return nil
	case "INVALID_INPUT":
		return ErrInvalidRequest
	case "FORBIDDEN", "REJECTED":
		return ErrForbidden
	case "NOT_FOUND":
		return ErrNotFound
	case "STEP_UP_REJECTED":
		return ErrAdminWriteStepUpRejected
	case "IDEMPOTENCY_CONFLICT":
		return ErrAdminWriteIdempotencyConflict
	case "VERSION_CONFLICT":
		return ErrAdminWriteVersionConflict
	case "INVALID_STATE":
		return ErrAdminWriteInvalidStateTransition
	case "CONFLICT":
		return ErrAdminWriteConflict
	default:
		return ErrUnavailable
	}
}

func usablePostgresAdminAPIKeyWriteRepository(
	repository *PostgresAdminAPIKeyWriteRepository,
	ctx context.Context,
) bool {
	return repository != nil &&
		!isNilDependency(repository.queryer) &&
		ctx != nil &&
		ctx.Err() == nil
}

func normalizeAdminAPIKeyOptionalTimes(item *APIKeyMetadata) {
	if item == nil {
		return
	}
	for _, value := range []*time.Time{
		item.ExpiresAt,
		item.LastUsedAt,
		item.RevokedAt,
	} {
		if value != nil {
			*value = value.UTC()
		}
	}
}

func postgresAdminAPIKeyWriteError(ctx context.Context, err error) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrUnavailable
	case errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return fmt.Errorf("%w: PostgreSQL API key command failed", ErrUnavailable)
	}
}
