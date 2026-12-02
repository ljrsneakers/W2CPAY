// Package webhookdispatcherpg implements the EXECUTE-only PostgreSQL boundary
// for durable Webhook materialization, fenced claiming, and attempt completion.
package webhookdispatcherpg

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookdispatcher"
)

const workerLoginRole = "w2cpay_worker_login"

const materializeSQL = `
SELECT materialized_count
FROM webhook.materialize_outbox_events_v1($1::integer)`

const claimSQL = `
SELECT *
FROM webhook.claim_deliveries_v1($1::uuid, $2::integer, $3::integer)`

const completeSQL = `
SELECT result_status, delivered_at
FROM webhook.complete_delivery_v1(
    $1::uuid, $2::varchar, $3::uuid, $4::integer,
    $5::uuid, $6::bigint, $7::integer,
    $8::bytea, $9::text, $10::inet, $11::inet
)`

const failSQL = `
SELECT result_status, next_attempt_at
FROM webhook.fail_delivery_v1(
    $1::uuid, $2::varchar, $3::uuid, $4::integer,
    $5::uuid, $6::bigint, $7::boolean,
    $8::varchar, $9::integer, $10::bytea, $11::text,
    $12::inet, $13::inet
)`

// boundarySQL rejects an unexpected session/current role, role attributes,
// search_path, or membership edge before any delivery can be claimed.
const boundarySQL = `
SELECT
    current_setting('max_prepared_transactions')::integer,
    session_user::text,
    current_user::text,
    COALESCE((
        SELECT
            login_role.rolname = 'w2cpay_worker_login'
            AND login_role.rolcanlogin
            AND login_role.rolinherit
            AND NOT login_role.rolsuper
            AND NOT login_role.rolcreatedb
            AND NOT login_role.rolcreaterole
            AND NOT login_role.rolreplication
            AND NOT login_role.rolbypassrls
            AND login_role.rolconnlimit = -1
            AND login_role.rolvaliduntil = 'infinity'::timestamptz
            AND login_role.rolconfig IS NOT DISTINCT FROM ARRAY[
                'search_path=pg_catalog, payments, infra, merchant, audit'
            ]::text[]
            AND session_user = 'w2cpay_worker_login'
            AND current_user = session_user
            AND current_setting('search_path') =
                'pg_catalog, payments, infra, merchant, audit'
            AND EXISTS (
                SELECT 1
                FROM pg_catalog.pg_roles AS capability
                WHERE capability.rolname = 'w2cpay_worker'
                  AND NOT capability.rolcanlogin
                  AND NOT capability.rolinherit
                  AND NOT capability.rolsuper
                  AND NOT capability.rolcreatedb
                  AND NOT capability.rolcreaterole
                  AND NOT capability.rolreplication
                  AND NOT capability.rolbypassrls
                  AND capability.rolconnlimit = -1
                  AND capability.rolvaliduntil = 'infinity'::timestamptz
                  AND capability.rolconfig IS NOT DISTINCT FROM ARRAY[
                      'search_path=pg_catalog, payments, infra, merchant, audit'
                  ]::text[]
            )
            AND EXISTS (
                SELECT 1
                FROM pg_catalog.pg_auth_members AS membership
                JOIN pg_catalog.pg_roles AS granted
                  ON granted.oid = membership.roleid
                WHERE membership.member = login_role.oid
                  AND granted.rolname = 'w2cpay_worker'
                  AND NOT membership.admin_option
                  AND membership.inherit_option
                  AND NOT membership.set_option
            )
            AND NOT EXISTS (
                SELECT 1
                FROM pg_catalog.pg_auth_members AS membership
                JOIN pg_catalog.pg_roles AS granted
                  ON granted.oid = membership.roleid
                JOIN pg_catalog.pg_roles AS member_role
                  ON member_role.oid = membership.member
                JOIN pg_catalog.pg_roles AS grantor_role
                  ON grantor_role.oid = membership.grantor
                WHERE (
                    granted.rolname IN ('w2cpay_worker_login', 'w2cpay_worker')
                    OR member_role.rolname IN ('w2cpay_worker_login', 'w2cpay_worker')
                    OR grantor_role.rolname IN ('w2cpay_worker_login', 'w2cpay_worker')
                )
                  AND NOT (
                    member_role.rolname = 'w2cpay_worker_login'
                    AND granted.rolname = 'w2cpay_worker'
                    AND NOT membership.admin_option
                    AND membership.inherit_option
                    AND NOT membership.set_option
                  )
            )
        FROM pg_catalog.pg_roles AS login_role
        WHERE login_role.rolname = session_user
    ), false)`

type rowScanner interface {
	Scan(...any) error
}

type rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type queryer interface {
	QueryRow(context.Context, string, ...any) rowScanner
	Query(context.Context, string, ...any) (rows, error)
}

type poolQueryer struct{ pool *pgxpool.Pool }

func (queryer poolQueryer) QueryRow(
	ctx context.Context,
	query string,
	arguments ...any,
) rowScanner {
	return queryer.pool.QueryRow(ctx, query, arguments...)
}

func (queryer poolQueryer) Query(
	ctx context.Context,
	query string,
	arguments ...any,
) (rows, error) {
	return queryer.pool.Query(ctx, query, arguments...)
}

type Repository struct{ queryer queryer }

func New(pool *pgxpool.Pool) (*Repository, error) {
	if pool == nil {
		return nil, webhookdispatcher.ErrInvalidConfiguration
	}
	return newRepository(poolQueryer{pool: pool})
}

func newRepository(queryer queryer) (*Repository, error) {
	if isNil(queryer) {
		return nil, webhookdispatcher.ErrInvalidConfiguration
	}
	return &Repository{queryer: queryer}, nil
}

func (repository *Repository) CheckBoundary(ctx context.Context) error {
	if repository == nil || isNil(repository.queryer) || ctx == nil {
		return webhookdispatcher.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var maxPrepared int32
	var sessionUser, currentUser string
	var strict bool
	if err := repository.queryer.QueryRow(ctx, boundarySQL).Scan(
		&maxPrepared,
		&sessionUser,
		&currentUser,
		&strict,
	); err != nil {
		return databaseError(ctx, "check Worker Webhook boundary", err)
	}
	if maxPrepared != 0 || sessionUser != workerLoginRole ||
		currentUser != workerLoginRole || !strict {
		return webhookdispatcher.ErrInvalidContract
	}
	return nil
}

func (repository *Repository) Claim(
	ctx context.Context,
	request webhookdispatcher.ClaimRequest,
) ([]webhookdispatcher.Delivery, error) {
	if repository == nil || isNil(repository.queryer) || ctx == nil ||
		request.Limit < 1 || request.Limit > 100 ||
		request.LeaseSeconds < 5 || request.LeaseSeconds > 300 ||
		request.LeaseOwner == "" {
		return nil, webhookdispatcher.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var materialized int32
	if err := repository.queryer.QueryRow(
		ctx,
		materializeSQL,
		request.Limit,
	).Scan(&materialized); err != nil {
		return nil, databaseError(ctx, "materialize Webhook outbox", err)
	}
	if materialized < 0 || int(materialized) > request.Limit {
		return nil, webhookdispatcher.ErrInvalidContract
	}

	claimedRows, err := repository.queryer.Query(
		ctx,
		claimSQL,
		request.LeaseOwner,
		request.LeaseSeconds,
		request.Limit,
	)
	if err != nil {
		return nil, databaseError(ctx, "claim Webhook deliveries", err)
	}
	defer claimedRows.Close()

	deliveries := make([]webhookdispatcher.Delivery, 0, request.Limit)
	for claimedRows.Next() {
		var delivery webhookdispatcher.Delivery
		if err := claimedRows.Scan(
			&delivery.DeliveryUUID,
			&delivery.DeliveryID,
			&delivery.OutboxEventID,
			&delivery.EventID,
			&delivery.EventType,
			&delivery.MerchantID,
			&delivery.StoreID,
			&delivery.InvoiceID,
			&delivery.EndpointID,
			&delivery.CallbackURL,
			&delivery.ProtocolSignatureVersion,
			&delivery.SecretVersion,
			&delivery.Secret.EnvelopeVersion,
			&delivery.Secret.Ciphertext,
			&delivery.Secret.Nonce,
			&delivery.Secret.KeyVersion,
			&delivery.Payload,
			&delivery.AttemptCount,
			&delivery.Lease.Owner,
			&delivery.Lease.Generation,
			&delivery.Lease.ExpiresAt,
			&delivery.RequestTimestamp,
			&delivery.CreatedAt,
		); err != nil {
			return nil, databaseError(ctx, "scan Webhook delivery", err)
		}
		deliveries = append(deliveries, delivery)
		if len(deliveries) > request.Limit {
			return nil, webhookdispatcher.ErrInvalidContract
		}
	}
	if err := claimedRows.Err(); err != nil {
		return nil, databaseError(ctx, "iterate Webhook deliveries", err)
	}
	return deliveries, nil
}

func (repository *Repository) Complete(
	ctx context.Context,
	completion webhookdispatcher.Completion,
) (webhookdispatcher.CompletionResult, error) {
	if repository == nil || isNil(repository.queryer) || ctx == nil ||
		completion.DeliveryUUID == "" || completion.DeliveryID == "" ||
		completion.OutboxEventID == "" || completion.AttemptCount < 1 ||
		completion.Lease.Owner == "" || completion.Lease.Generation < 1 {
		return webhookdispatcher.CompletionResult{},
			webhookdispatcher.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return webhookdispatcher.CompletionResult{}, err
	}

	switch completion.Outcome {
	case webhookdispatcher.CompletionDelivered:
		if completion.HTTPStatus == nil {
			return webhookdispatcher.CompletionResult{},
				webhookdispatcher.ErrInvalidContract
		}
		var status string
		var deliveredAt *time.Time
		err := repository.queryer.QueryRow(
			ctx,
			completeSQL,
			completion.DeliveryUUID,
			completion.DeliveryID,
			completion.OutboxEventID,
			completion.AttemptCount,
			completion.Lease.Owner,
			completion.Lease.Generation,
			*completion.HTTPStatus,
			nullBytes(completion.ResponseDigest),
			nullString(completion.ResponseBody),
			nullString(completion.ResolvedIP),
			nullString(completion.RemoteIP),
		).Scan(&status, &deliveredAt)
		if err != nil {
			return webhookdispatcher.CompletionResult{},
				databaseError(ctx, "complete Webhook delivery", err)
		}
		return mapCompletionStatus(status, deliveredAt != nil)

	case webhookdispatcher.CompletionRetryable,
		webhookdispatcher.CompletionTerminal:
		var status string
		var nextAttemptAt *time.Time
		err := repository.queryer.QueryRow(
			ctx,
			failSQL,
			completion.DeliveryUUID,
			completion.DeliveryID,
			completion.OutboxEventID,
			completion.AttemptCount,
			completion.Lease.Owner,
			completion.Lease.Generation,
			completion.Outcome == webhookdispatcher.CompletionRetryable,
			completion.ErrorCode,
			nullInt(completion.HTTPStatus),
			nullBytes(completion.ResponseDigest),
			nullString(completion.ResponseBody),
			nullString(completion.ResolvedIP),
			nullString(completion.RemoteIP),
		).Scan(&status, &nextAttemptAt)
		if err != nil {
			return webhookdispatcher.CompletionResult{},
				databaseError(ctx, "fail Webhook delivery", err)
		}
		return mapFailureStatus(status, nextAttemptAt)
	default:
		return webhookdispatcher.CompletionResult{},
			webhookdispatcher.ErrInvalidContract
	}
}

func mapCompletionStatus(
	status string,
	hasDeliveredAt bool,
) (webhookdispatcher.CompletionResult, error) {
	switch status {
	case "DELIVERED":
		if !hasDeliveredAt {
			return webhookdispatcher.CompletionResult{},
				webhookdispatcher.ErrInvalidContract
		}
		return webhookdispatcher.CompletionResult{
			Status: webhookdispatcher.CompletionApplied,
		}, nil
	case "STALE_LEASE":
		if hasDeliveredAt {
			return webhookdispatcher.CompletionResult{},
				webhookdispatcher.ErrInvalidContract
		}
		return webhookdispatcher.CompletionResult{
			Status: webhookdispatcher.CompletionStaleLease,
		}, nil
	default:
		return webhookdispatcher.CompletionResult{},
			webhookdispatcher.ErrInvalidContract
	}
}

func mapFailureStatus(
	status string,
	nextAttemptAt *time.Time,
) (webhookdispatcher.CompletionResult, error) {
	switch status {
	case "RETRYING":
		if nextAttemptAt == nil {
			return webhookdispatcher.CompletionResult{},
				webhookdispatcher.ErrInvalidContract
		}
	case "DEAD_LETTER":
		if nextAttemptAt != nil {
			return webhookdispatcher.CompletionResult{},
				webhookdispatcher.ErrInvalidContract
		}
	case "STALE_LEASE":
		if nextAttemptAt != nil {
			return webhookdispatcher.CompletionResult{},
				webhookdispatcher.ErrInvalidContract
		}
		return webhookdispatcher.CompletionResult{
			Status: webhookdispatcher.CompletionStaleLease,
		}, nil
	default:
		return webhookdispatcher.CompletionResult{},
			webhookdispatcher.ErrInvalidContract
	}
	return webhookdispatcher.CompletionResult{
		Status: webhookdispatcher.CompletionApplied,
	}, nil
}

func databaseError(ctx context.Context, operation string, err error) error {
	if err == nil {
		return nil
	}
	if contextError := ctx.Err(); contextError != nil {
		return contextError
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return webhookdispatcher.ErrInvalidContract
	}
	return fmt.Errorf(
		"%s: %w: %w",
		operation,
		webhookdispatcher.ErrRepositoryUnavailable,
		err,
	)
}

func nullString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func nullBytes(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}

func nullInt(value *int) any {
	if value == nil {
		return nil
	}
	return *value
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
