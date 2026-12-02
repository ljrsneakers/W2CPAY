package tenant

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrInvalidPostgresAdminWriteConfig = errors.New(
		"invalid tenant administrator PostgreSQL write configuration",
	)
	ErrInvalidPostgresAdminWriteCommand = errors.New(
		"invalid tenant administrator PostgreSQL write command",
	)
)

type adminWriteRowQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// PostgresAdminWriteRepository deliberately exposes no table-level mutation.
// The API database role may execute only the owner-owned functions called
// below; those functions own Step-up consumption, live RBAC revalidation,
// idempotency, controlled state transitions, and Audit atomicity.
type PostgresAdminWriteRepository struct {
	queryer adminWriteRowQuerier
}

func NewPostgresAdminWriteRepository(
	queryer adminWriteRowQuerier,
) (*PostgresAdminWriteRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidPostgresAdminWriteConfig
	}
	return &PostgresAdminWriteRepository{queryer: queryer}, nil
}

func (repository *PostgresAdminWriteRepository) CreateMerchant(
	ctx context.Context,
	command CreateMerchantCommand,
) (CreateMerchantResult, error) {
	if !usablePostgresAdminWriteRepository(repository, ctx) ||
		!validCreateMerchantCommand(command) {
		return CreateMerchantResult{}, ErrInvalidPostgresAdminWriteCommand
	}

	var (
		status       string
		replayed     bool
		item         Merchant
		hasCreatedAt bool
		hasUpdatedAt bool
	)
	err := repository.queryer.QueryRow(ctx, `
		SELECT
			result.result_status,
			COALESCE(result.result_replayed, false),
			COALESCE(result.result_merchant_no, ''),
			COALESCE(result.result_name, ''),
			COALESCE(result.result_tenant_status, ''),
			COALESCE(result.result_timezone, ''),
			COALESCE(result.result_default_pricing_currency, ''),
			COALESCE(result.result_default_pricing_currency_kind, ''),
			COALESCE(result.result_default_markup_bps, 0),
			COALESCE(result.result_version, 0),
			COALESCE(result.result_created_at, 'epoch'::timestamptz),
			COALESCE(result.result_updated_at, 'epoch'::timestamptz),
			result.result_created_at IS NOT NULL,
			result.result_updated_at IS NOT NULL
		FROM merchant.create_admin_merchant_v2(
			$1::uuid,
			$2::uuid,
			$3::bytea,
			$4::bytea,
			$5::bytea,
			$6::bytea,
			$7::varchar,
			$8::varchar,
			$9::varchar,
			$10::integer,
			$11::text,
			$12::inet,
			$13::varchar,
			$14::varchar
		) AS result
	`,
		command.UserID,
		command.SessionID,
		command.StepUpProofHash[:],
		command.StepUpBindingHash[:],
		command.RawBodyHash[:],
		command.IdempotencyKeyHash[:],
		command.Name,
		command.Timezone,
		command.PricingCurrency,
		command.DefaultMarkupBPS,
		command.Reason,
		command.ClientIP.String(),
		command.UserAgent,
		command.RequestID,
	).Scan(
		&status,
		&replayed,
		&item.MerchantNo,
		&item.Name,
		&item.Status,
		&item.Timezone,
		&item.DefaultPricingCurrency.Code,
		&item.DefaultPricingCurrency.Kind,
		&item.DefaultMarkupBPS,
		&item.Version,
		&item.CreatedAt,
		&item.UpdatedAt,
		&hasCreatedAt,
		&hasUpdatedAt,
	)
	if err != nil {
		return CreateMerchantResult{}, postgresAdminWriteError(ctx, err)
	}
	if err := mapPostgresAdminWriteStatus(status, replayed); err != nil {
		return CreateMerchantResult{}, err
	}
	normalizeAdminWriteTime(&item.CreatedAt, hasCreatedAt)
	normalizeAdminWriteTime(&item.UpdatedAt, hasUpdatedAt)
	if !hasCreatedAt ||
		!hasUpdatedAt ||
		item.Status != "DISABLED" ||
		!validMerchant(item) {
		return CreateMerchantResult{}, ErrUnavailable
	}
	return CreateMerchantResult{
		Merchant: item,
		Replayed: replayed,
	}, nil
}

func (repository *PostgresAdminWriteRepository) CreateStore(
	ctx context.Context,
	command CreateStoreCommand,
) (CreateStoreResult, error) {
	if !usablePostgresAdminWriteRepository(repository, ctx) ||
		!validCreateStoreCommand(command) {
		return CreateStoreResult{}, ErrInvalidPostgresAdminWriteCommand
	}

	var (
		status       string
		replayed     bool
		item         Store
		hasCreatedAt bool
		hasUpdatedAt bool
	)
	err := repository.queryer.QueryRow(ctx, `
		SELECT
			result.result_status,
			COALESCE(result.result_replayed, false),
			COALESCE(result.result_merchant_no, ''),
			COALESCE(result.result_store_no, ''),
			COALESCE(result.result_name, ''),
			COALESCE(result.result_domain, ''),
			COALESCE(result.result_tenant_status, ''),
			COALESCE(result.result_default_pricing_currency, ''),
			COALESCE(result.result_default_pricing_currency_kind, ''),
			COALESCE(result.result_matching_mode, ''),
			COALESCE(result.result_invoice_ttl_seconds, 0),
			COALESCE(result.result_late_payment_window_seconds, 0),
			COALESCE(result.result_markup_bps, 0),
			COALESCE(result.result_version, 0),
			COALESCE(result.result_created_at, 'epoch'::timestamptz),
			COALESCE(result.result_updated_at, 'epoch'::timestamptz),
			result.result_created_at IS NOT NULL,
			result.result_updated_at IS NOT NULL
		FROM merchant.create_admin_store_v2(
			$1::uuid,
			$2::uuid,
			$3::bytea,
			$4::bytea,
			$5::bytea,
			$6::bytea,
			$7::varchar,
			$8::varchar,
			$9::varchar,
			$10::varchar,
			$11::varchar,
			$12::integer,
			$13::integer,
			$14::integer,
			$15::text,
			$16::inet,
			$17::varchar,
			$18::varchar
		) AS result
	`,
		command.UserID,
		command.SessionID,
		command.StepUpProofHash[:],
		command.StepUpBindingHash[:],
		command.RawBodyHash[:],
		command.IdempotencyKeyHash[:],
		command.MerchantNo,
		command.Name,
		command.Domain,
		command.PricingCurrency,
		command.MatchingMode,
		command.InvoiceTTLSeconds,
		command.LatePaymentWindowSecs,
		command.MarkupBPS,
		command.Reason,
		command.ClientIP.String(),
		command.UserAgent,
		command.RequestID,
	).Scan(
		&status,
		&replayed,
		&item.MerchantNo,
		&item.StoreNo,
		&item.Name,
		&item.Domain,
		&item.Status,
		&item.DefaultPricingCurrency.Code,
		&item.DefaultPricingCurrency.Kind,
		&item.MatchingMode,
		&item.InvoiceTTLSeconds,
		&item.LatePaymentWindowSecs,
		&item.MarkupBPS,
		&item.Version,
		&item.CreatedAt,
		&item.UpdatedAt,
		&hasCreatedAt,
		&hasUpdatedAt,
	)
	if err != nil {
		return CreateStoreResult{}, postgresAdminWriteError(ctx, err)
	}
	if err := mapPostgresAdminWriteStatus(status, replayed); err != nil {
		return CreateStoreResult{}, err
	}
	normalizeAdminWriteTime(&item.CreatedAt, hasCreatedAt)
	normalizeAdminWriteTime(&item.UpdatedAt, hasUpdatedAt)
	if !hasCreatedAt ||
		!hasUpdatedAt ||
		item.Status != "DISABLED" ||
		item.SuccessURL != "" ||
		item.CancelURL != "" ||
		item.LogoURL != "" ||
		!validStore(item) {
		return CreateStoreResult{}, ErrUnavailable
	}
	return CreateStoreResult{
		Store:    cloneStore(item),
		Replayed: replayed,
	}, nil
}

func (repository *PostgresAdminWriteRepository) UpdateMerchant(
	ctx context.Context,
	command UpdateMerchantCommand,
) (MerchantMutationResult, error) {
	if !usablePostgresAdminWriteRepository(repository, ctx) ||
		!validUpdateMerchantCommand(command) {
		return MerchantMutationResult{}, ErrInvalidPostgresAdminWriteCommand
	}
	status, result, err := scanPostgresAdminMerchantMutation(
		ctx,
		repository.queryer.QueryRow(ctx, `
			SELECT
				result.result_status,
				COALESCE(result.result_replayed, false),
				COALESCE(result.result_merchant_no, ''),
				COALESCE(result.result_name, ''),
				COALESCE(result.result_tenant_status, ''),
				COALESCE(result.result_timezone, ''),
				COALESCE(result.result_default_pricing_currency, ''),
				COALESCE(result.result_default_pricing_currency_kind, ''),
				COALESCE(result.result_default_markup_bps, 0),
				COALESCE(result.result_version, 0),
				COALESCE(result.result_created_at, 'epoch'::timestamptz),
				COALESCE(result.result_updated_at, 'epoch'::timestamptz),
				result.result_created_at IS NOT NULL,
				result.result_updated_at IS NOT NULL
			FROM merchant.update_admin_merchant_configuration(
				$1::uuid, $2::uuid, $3::bytea, $4::bytea,
				$5::bytea, $6::bytea, $7::varchar, $8::varchar,
				$9::varchar, $10::varchar, $11::integer, $12::bigint,
				$13::text, $14::inet, $15::varchar, $16::varchar
			) AS result
		`,
			command.UserID,
			command.SessionID,
			command.StepUpProofHash[:],
			command.StepUpBindingHash[:],
			command.RawBodyHash[:],
			command.IdempotencyKeyHash[:],
			command.MerchantNo,
			command.Name,
			command.Timezone,
			command.PricingCurrency,
			command.DefaultMarkupBPS,
			command.ExpectedVersion,
			command.Reason,
			command.ClientIP.String(),
			command.UserAgent,
			command.RequestID,
		),
	)
	if err != nil {
		return MerchantMutationResult{}, err
	}
	if err := mapPostgresAdminMutationStatus(
		status,
		result.Replayed,
		"UPDATED",
	); err != nil {
		return MerchantMutationResult{}, err
	}
	if result.Merchant.MerchantNo != command.MerchantNo ||
		result.Merchant.Status != "DISABLED" ||
		result.Merchant.Version != command.ExpectedVersion+1 {
		return MerchantMutationResult{}, ErrUnavailable
	}
	return result, nil
}

func (repository *PostgresAdminWriteRepository) ActivateMerchant(
	ctx context.Context,
	command ActivateMerchantCommand,
) (MerchantMutationResult, error) {
	if !usablePostgresAdminWriteRepository(repository, ctx) ||
		!validActivateMerchantCommand(command) {
		return MerchantMutationResult{}, ErrInvalidPostgresAdminWriteCommand
	}
	status, result, err := scanPostgresAdminMerchantMutation(
		ctx,
		repository.queryer.QueryRow(ctx, `
			SELECT
				result.result_status,
				COALESCE(result.result_replayed, false),
				COALESCE(result.result_merchant_no, ''),
				COALESCE(result.result_name, ''),
				COALESCE(result.result_tenant_status, ''),
				COALESCE(result.result_timezone, ''),
				COALESCE(result.result_default_pricing_currency, ''),
				COALESCE(result.result_default_pricing_currency_kind, ''),
				COALESCE(result.result_default_markup_bps, 0),
				COALESCE(result.result_version, 0),
				COALESCE(result.result_created_at, 'epoch'::timestamptz),
				COALESCE(result.result_updated_at, 'epoch'::timestamptz),
				result.result_created_at IS NOT NULL,
				result.result_updated_at IS NOT NULL
			FROM merchant.activate_admin_merchant(
				$1::uuid, $2::uuid, $3::bytea, $4::bytea,
				$5::bytea, $6::bytea, $7::varchar, $8::bigint,
				$9::text, $10::inet, $11::varchar, $12::varchar
			) AS result
		`,
			command.UserID,
			command.SessionID,
			command.StepUpProofHash[:],
			command.StepUpBindingHash[:],
			command.RawBodyHash[:],
			command.IdempotencyKeyHash[:],
			command.MerchantNo,
			command.ExpectedVersion,
			command.Reason,
			command.ClientIP.String(),
			command.UserAgent,
			command.RequestID,
		),
	)
	if err != nil {
		return MerchantMutationResult{}, err
	}
	if err := mapPostgresAdminMutationStatus(
		status,
		result.Replayed,
		"ACTIVATED",
	); err != nil {
		return MerchantMutationResult{}, err
	}
	if result.Merchant.MerchantNo != command.MerchantNo ||
		result.Merchant.Status != "ACTIVE" ||
		result.Merchant.Version != command.ExpectedVersion+1 {
		return MerchantMutationResult{}, ErrUnavailable
	}
	return result, nil
}

func (repository *PostgresAdminWriteRepository) UpdateStore(
	ctx context.Context,
	command UpdateStoreCommand,
) (StoreMutationResult, error) {
	if !usablePostgresAdminWriteRepository(repository, ctx) ||
		!validUpdateStoreCommand(command) {
		return StoreMutationResult{}, ErrInvalidPostgresAdminWriteCommand
	}
	status, result, err := scanPostgresAdminStoreMutation(
		ctx,
		repository.queryer.QueryRow(ctx, `
			SELECT
				result.result_status,
				COALESCE(result.result_replayed, false),
				COALESCE(result.result_merchant_no, ''),
				COALESCE(result.result_store_no, ''),
				COALESCE(result.result_name, ''),
				COALESCE(result.result_domain, ''),
				COALESCE(result.result_tenant_status, ''),
				COALESCE(result.result_default_pricing_currency, ''),
				COALESCE(result.result_default_pricing_currency_kind, ''),
				COALESCE(result.result_matching_mode, ''),
				COALESCE(result.result_invoice_ttl_seconds, 0),
				COALESCE(result.result_late_payment_window_seconds, 0),
				COALESCE(result.result_markup_bps, 0),
				COALESCE(result.result_version, 0),
				COALESCE(result.result_created_at, 'epoch'::timestamptz),
				COALESCE(result.result_updated_at, 'epoch'::timestamptz),
				result.result_created_at IS NOT NULL,
				result.result_updated_at IS NOT NULL
			FROM merchant.update_admin_store_configuration(
				$1::uuid, $2::uuid, $3::bytea, $4::bytea,
				$5::bytea, $6::bytea, $7::varchar, $8::varchar,
				$9::varchar, $10::varchar, $11::varchar, $12::varchar,
				$13::integer, $14::integer, $15::integer, $16::bigint,
				$17::text, $18::inet, $19::varchar, $20::varchar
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
			command.Name,
			command.Domain,
			command.PricingCurrency,
			command.MatchingMode,
			command.InvoiceTTLSeconds,
			command.LatePaymentWindowSecs,
			command.MarkupBPS,
			command.ExpectedVersion,
			command.Reason,
			command.ClientIP.String(),
			command.UserAgent,
			command.RequestID,
		),
	)
	if err != nil {
		return StoreMutationResult{}, err
	}
	if err := mapPostgresAdminMutationStatus(
		status,
		result.Replayed,
		"UPDATED",
	); err != nil {
		return StoreMutationResult{}, err
	}
	if result.Store.MerchantNo != command.MerchantNo ||
		result.Store.StoreNo != command.StoreNo ||
		result.Store.Status != "DISABLED" ||
		result.Store.Version != command.ExpectedVersion+1 {
		return StoreMutationResult{}, ErrUnavailable
	}
	return result, nil
}

func (repository *PostgresAdminWriteRepository) ActivateStore(
	ctx context.Context,
	command ActivateStoreCommand,
) (StoreMutationResult, error) {
	if !usablePostgresAdminWriteRepository(repository, ctx) ||
		!validActivateStoreCommand(command) {
		return StoreMutationResult{}, ErrInvalidPostgresAdminWriteCommand
	}
	status, result, err := scanPostgresAdminStoreMutation(
		ctx,
		repository.queryer.QueryRow(ctx, `
			SELECT
				result.result_status,
				COALESCE(result.result_replayed, false),
				COALESCE(result.result_merchant_no, ''),
				COALESCE(result.result_store_no, ''),
				COALESCE(result.result_name, ''),
				COALESCE(result.result_domain, ''),
				COALESCE(result.result_tenant_status, ''),
				COALESCE(result.result_default_pricing_currency, ''),
				COALESCE(result.result_default_pricing_currency_kind, ''),
				COALESCE(result.result_matching_mode, ''),
				COALESCE(result.result_invoice_ttl_seconds, 0),
				COALESCE(result.result_late_payment_window_seconds, 0),
				COALESCE(result.result_markup_bps, 0),
				COALESCE(result.result_version, 0),
				COALESCE(result.result_created_at, 'epoch'::timestamptz),
				COALESCE(result.result_updated_at, 'epoch'::timestamptz),
				result.result_created_at IS NOT NULL,
				result.result_updated_at IS NOT NULL
			FROM merchant.activate_admin_store(
				$1::uuid, $2::uuid, $3::bytea, $4::bytea,
				$5::bytea, $6::bytea, $7::varchar, $8::varchar,
				$9::bigint, $10::text, $11::inet, $12::varchar,
				$13::varchar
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
			command.ExpectedVersion,
			command.Reason,
			command.ClientIP.String(),
			command.UserAgent,
			command.RequestID,
		),
	)
	if err != nil {
		return StoreMutationResult{}, err
	}
	if err := mapPostgresAdminMutationStatus(
		status,
		result.Replayed,
		"ACTIVATED",
	); err != nil {
		return StoreMutationResult{}, err
	}
	if result.Store.MerchantNo != command.MerchantNo ||
		result.Store.StoreNo != command.StoreNo ||
		result.Store.Status != "ACTIVE" ||
		result.Store.Version != command.ExpectedVersion+1 {
		return StoreMutationResult{}, ErrUnavailable
	}
	return result, nil
}

func scanPostgresAdminMerchantMutation(
	ctx context.Context,
	row pgx.Row,
) (string, MerchantMutationResult, error) {
	var (
		status       string
		result       MerchantMutationResult
		hasCreatedAt bool
		hasUpdatedAt bool
	)
	err := row.Scan(
		&status,
		&result.Replayed,
		&result.Merchant.MerchantNo,
		&result.Merchant.Name,
		&result.Merchant.Status,
		&result.Merchant.Timezone,
		&result.Merchant.DefaultPricingCurrency.Code,
		&result.Merchant.DefaultPricingCurrency.Kind,
		&result.Merchant.DefaultMarkupBPS,
		&result.Merchant.Version,
		&result.Merchant.CreatedAt,
		&result.Merchant.UpdatedAt,
		&hasCreatedAt,
		&hasUpdatedAt,
	)
	if err != nil {
		return "", MerchantMutationResult{}, postgresAdminWriteError(ctx, err)
	}
	normalizeAdminWriteTime(&result.Merchant.CreatedAt, hasCreatedAt)
	normalizeAdminWriteTime(&result.Merchant.UpdatedAt, hasUpdatedAt)
	if status == "UPDATED" || status == "ACTIVATED" || status == "REPLAYED" {
		if !hasCreatedAt || !hasUpdatedAt || !validMerchant(result.Merchant) {
			return "", MerchantMutationResult{}, ErrUnavailable
		}
	}
	return status, result, nil
}

func scanPostgresAdminStoreMutation(
	ctx context.Context,
	row pgx.Row,
) (string, StoreMutationResult, error) {
	var (
		status       string
		result       StoreMutationResult
		hasCreatedAt bool
		hasUpdatedAt bool
	)
	err := row.Scan(
		&status,
		&result.Replayed,
		&result.Store.MerchantNo,
		&result.Store.StoreNo,
		&result.Store.Name,
		&result.Store.Domain,
		&result.Store.Status,
		&result.Store.DefaultPricingCurrency.Code,
		&result.Store.DefaultPricingCurrency.Kind,
		&result.Store.MatchingMode,
		&result.Store.InvoiceTTLSeconds,
		&result.Store.LatePaymentWindowSecs,
		&result.Store.MarkupBPS,
		&result.Store.Version,
		&result.Store.CreatedAt,
		&result.Store.UpdatedAt,
		&hasCreatedAt,
		&hasUpdatedAt,
	)
	if err != nil {
		return "", StoreMutationResult{}, postgresAdminWriteError(ctx, err)
	}
	normalizeAdminWriteTime(&result.Store.CreatedAt, hasCreatedAt)
	normalizeAdminWriteTime(&result.Store.UpdatedAt, hasUpdatedAt)
	if status == "UPDATED" || status == "ACTIVATED" || status == "REPLAYED" {
		if !hasCreatedAt || !hasUpdatedAt || !validStore(result.Store) {
			return "", StoreMutationResult{}, ErrUnavailable
		}
	}
	return status, result, nil
}

func mapPostgresAdminWriteStatus(status string, replayed bool) error {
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
	case "IDEMPOTENCY_CONFLICT", "CONFLICT":
		return ErrAdminWriteIdempotencyConflict
	default:
		return ErrUnavailable
	}
}

func mapPostgresAdminMutationStatus(
	status string,
	replayed bool,
	successStatus string,
) error {
	switch status {
	case successStatus:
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
	case "REJECTED", "FORBIDDEN":
		return ErrForbidden
	case "STEP_UP_REJECTED":
		return ErrAdminWriteStepUpRejected
	case "NOT_FOUND":
		return ErrNotFound
	case "IDEMPOTENCY_CONFLICT":
		return ErrAdminWriteIdempotencyConflict
	case "VERSION_CONFLICT":
		return ErrAdminWriteVersionConflict
	case "INVALID_STATE":
		return ErrAdminWriteInvalidStateTransition
	case "NOT_READY":
		return ErrAdminWriteActivationNotReady
	case "PRICING_CURRENCY_UNAVAILABLE":
		return ErrAdminWritePricingCurrencyUnavailable
	default:
		return ErrUnavailable
	}
}

func usablePostgresAdminWriteRepository(
	repository *PostgresAdminWriteRepository,
	ctx context.Context,
) bool {
	return repository != nil &&
		!isNilDependency(repository.queryer) &&
		ctx != nil &&
		ctx.Err() == nil
}

func normalizeAdminWriteTime(value *time.Time, present bool) {
	if value == nil {
		return
	}
	if !present {
		*value = time.Time{}
		return
	}
	*value = value.UTC()
}

func postgresAdminWriteError(ctx context.Context, err error) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: PostgreSQL command failed", ErrUnavailable)
}
