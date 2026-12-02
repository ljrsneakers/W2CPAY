// Package webhookendpointpg is the fail-closed PostgreSQL boundary for the
// merchant Webhook endpoint aggregate. It deliberately uses only reviewed
// SECURITY DEFINER functions; the API login must never receive table access.
package webhookendpointpg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpoint"
)

const apiLoginRole = "w2cpay_api_login"

// These V2 contracts return the aggregate projection from the same transaction
// that performed the mutation. A subsequent table read would introduce a TOCTOU
// window and would require unsafe table privileges on the API role.
const resolveSQL = `SELECT * FROM webhook.resolve_endpoint_v2($1::uuid,$2::uuid,$3::varchar)`
const createSQL = `SELECT * FROM webhook.create_endpoint_v2($1::uuid,$2::varchar,$3::uuid,$4::uuid,$5::text,$6::varchar,$7::text,$8::boolean,$9::text,$10::uuid,$11::bytea,$12::bytea,$13::integer,$14::uuid,$15::uuid,$16::varchar,$17::bytea,$18::bytea,$19::bytea,$20::bytea,$21::inet,$22::varchar)`
const activateSQL = `SELECT * FROM webhook.activate_endpoint_v2($1::varchar,$2::uuid,$3::uuid,$4::bigint,$5::uuid,$6::bytea,$7::bytea,$8::bigint,$9::timestamptz,$10::timestamptz,$11::uuid,$12::uuid,$13::text,$14::varchar,$15::bytea,$16::bytea,$17::bytea,$18::bytea,$19::inet,$20::varchar)`
const rotateSQL = `SELECT * FROM webhook.rotate_endpoint_secret_v2($1::varchar,$2::uuid,$3::uuid,$4::bigint,$5::integer,$6::uuid,$7::integer,$8::bytea,$9::bytea,$10::integer,$11::uuid,$12::uuid,$13::text,$14::varchar,$15::bytea,$16::bytea,$17::bytea,$18::bytea,$19::inet,$20::varchar)`
const disableSQL = `SELECT * FROM webhook.disable_endpoint_v2($1::varchar,$2::uuid,$3::uuid,$4::bigint,$5::uuid,$6::uuid,$7::text,$8::varchar,$9::bytea,$10::bytea,$11::bytea,$12::bytea,$13::inet,$14::varchar)`

const boundarySQL = `
SELECT session_user::text,current_user::text,COALESCE((
 SELECT login.rolname='w2cpay_api_login' AND login.rolcanlogin AND login.rolinherit
  AND NOT login.rolsuper AND NOT login.rolcreatedb AND NOT login.rolcreaterole
  AND NOT login.rolreplication AND NOT login.rolbypassrls
  AND login.rolconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit']::text[]
  AND session_user='w2cpay_api_login' AND current_user=session_user
  AND current_setting('search_path')='pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit'
  AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles capability
   WHERE capability.rolname='w2cpay_api' AND NOT capability.rolcanlogin
    AND NOT capability.rolinherit AND NOT capability.rolsuper
    AND NOT capability.rolcreatedb AND NOT capability.rolcreaterole
    AND NOT capability.rolreplication AND NOT capability.rolbypassrls
    AND capability.rolconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit']::text[])
  AND EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members membership
   JOIN pg_catalog.pg_roles granted ON granted.oid=membership.roleid
   WHERE membership.member=login.oid AND granted.rolname='w2cpay_api'
    AND NOT membership.admin_option AND membership.inherit_option
    AND NOT membership.set_option)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members membership
   JOIN pg_catalog.pg_roles granted ON granted.oid=membership.roleid
   JOIN pg_catalog.pg_roles member_role ON member_role.oid=membership.member
   WHERE (member_role.rolname IN ('w2cpay_api_login','w2cpay_api')
       OR granted.rolname IN ('w2cpay_api_login','w2cpay_api'))
    AND NOT (member_role.rolname='w2cpay_api_login'
      AND granted.rolname='w2cpay_api'
      AND NOT membership.admin_option AND membership.inherit_option
      AND NOT membership.set_option))
  AND NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants grants
   WHERE grants.grantee IN ('w2cpay_api','w2cpay_api_login')
    AND grants.table_schema='webhook')
 FROM pg_catalog.pg_roles login WHERE login.rolname=session_user),false)`

type rowScanner interface{ Scan(...any) error }
type queryer interface {
	QueryRow(context.Context, string, ...any) rowScanner
}
type poolQueryer struct{ pool *pgxpool.Pool }

func (p poolQueryer) QueryRow(ctx context.Context, q string, a ...any) rowScanner {
	return p.pool.QueryRow(ctx, q, a...)
}

type Repository struct{ queryer queryer }

func New(pool *pgxpool.Pool) (*Repository, error) {
	if pool == nil {
		return nil, webhookendpoint.ErrInvalidConfig
	}
	return newRepository(poolQueryer{pool})
}
func newRepository(q queryer) (*Repository, error) {
	if isNil(q) {
		return nil, webhookendpoint.ErrInvalidConfig
	}
	return &Repository{q}, nil
}

func (r *Repository) CheckBoundary(ctx context.Context) error {
	if !usable(r, ctx) {
		return webhookendpoint.ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var session, current string
	var strict bool
	if err := r.queryer.QueryRow(ctx, boundarySQL).Scan(&session, &current, &strict); err != nil {
		return dbError(ctx, "check boundary", err)
	}
	if session != apiLoginRole || current != apiLoginRole || !strict {
		return webhookendpoint.ErrUnavailable
	}
	return nil
}

func (r *Repository) Resolve(ctx context.Context, merchantID, storeID, endpointNo string) (webhookendpoint.Endpoint, error) {
	if !usable(r, ctx) || merchantID == "" || storeID == "" || endpointNo == "" {
		return webhookendpoint.Endpoint{}, webhookendpoint.ErrInvalidRequest
	}
	return r.scanEndpoint(ctx, "resolve endpoint", resolveSQL, merchantID, storeID, endpointNo)
}

func (r *Repository) Create(ctx context.Context, c webhookendpoint.CreateRepositoryCommand) (webhookendpoint.RepositoryResult, error) {
	if !usable(r, ctx) {
		return webhookendpoint.RepositoryResult{}, webhookendpoint.ErrInvalidConfig
	}
	host, err := normalizedHost(c.URL)
	if err != nil {
		return webhookendpoint.RepositoryResult{}, webhookendpoint.ErrInvalidRequest
	}
	args := []any{c.EndpointID, c.EndpointNo, c.MerchantID, c.StoreID, c.URL, host, c.Description, c.IsDefault, c.Reason, c.IssuanceID, c.Secret.Envelope.Ciphertext, c.Secret.Envelope.Nonce, c.Secret.Envelope.KeyVersion, c.Security.ActorID, c.Security.SessionID, c.Security.RequestID, c.Security.StepUpProofHash[:], c.Security.RawBodyHash[:], c.Security.IdempotencyKeyHash[:], c.Security.StepUpBindingHash[:], c.Security.ClientIP.String(), c.Security.UserAgent}
	return r.scanResult(ctx, "create endpoint", createSQL, c.IssuanceID, args...)
}
func (r *Repository) Activate(ctx context.Context, c webhookendpoint.ActivateCommand) (webhookendpoint.RepositoryResult, error) {
	if !usable(r, ctx) {
		return webhookendpoint.RepositoryResult{}, webhookendpoint.ErrInvalidConfig
	}
	a := []any{c.EndpointNo, c.MerchantID, c.StoreID, c.ExpectedVersion, c.VerificationID, c.VerificationProofHash[:], c.VerifiedURLHash[:], c.VerifiedEndpointVersion, c.VerifiedAt, c.VerificationExpiresAt, c.Security.ActorID, c.Security.SessionID, c.Reason, c.Security.RequestID, c.Security.StepUpProofHash[:], c.Security.RawBodyHash[:], c.Security.IdempotencyKeyHash[:], c.Security.StepUpBindingHash[:], c.Security.ClientIP.String(), c.Security.UserAgent}
	return r.scanResult(ctx, "activate endpoint", activateSQL, "", a...)
}
func (r *Repository) RotateSecret(ctx context.Context, c webhookendpoint.RotateRepositoryCommand) (webhookendpoint.RepositoryResult, error) {
	if !usable(r, ctx) {
		return webhookendpoint.RepositoryResult{}, webhookendpoint.ErrInvalidConfig
	}
	a := []any{c.EndpointNo, c.MerchantID, c.StoreID, c.ExpectedVersion, c.GraceSeconds, c.IssuanceID, c.Secret.SecretVersion, c.Secret.Envelope.Ciphertext, c.Secret.Envelope.Nonce, c.Secret.Envelope.KeyVersion, c.Security.ActorID, c.Security.SessionID, c.Reason, c.Security.RequestID, c.Security.StepUpProofHash[:], c.Security.RawBodyHash[:], c.Security.IdempotencyKeyHash[:], c.Security.StepUpBindingHash[:], c.Security.ClientIP.String(), c.Security.UserAgent}
	return r.scanResult(ctx, "rotate endpoint secret", rotateSQL, c.IssuanceID, a...)
}
func (r *Repository) Disable(ctx context.Context, c webhookendpoint.MutationCommand) (webhookendpoint.RepositoryResult, error) {
	if !usable(r, ctx) {
		return webhookendpoint.RepositoryResult{}, webhookendpoint.ErrInvalidConfig
	}
	a := []any{c.EndpointNo, c.MerchantID, c.StoreID, c.ExpectedVersion, c.Security.ActorID, c.Security.SessionID, c.Reason, c.Security.RequestID, c.Security.StepUpProofHash[:], c.Security.RawBodyHash[:], c.Security.IdempotencyKeyHash[:], c.Security.StepUpBindingHash[:], c.Security.ClientIP.String(), c.Security.UserAgent}
	return r.scanResult(ctx, "disable endpoint", disableSQL, "", a...)
}

// Every V2 mutation returns this exact projection, including the idempotency
// outcome and issuance identity. NULL/COALESCE masking is intentionally absent.
func (r *Repository) scanResult(ctx context.Context, op, q, expectedIssuance string, args ...any) (webhookendpoint.RepositoryResult, error) {
	var out webhookendpoint.RepositoryResult
	var created, updated time.Time
	err := r.queryer.QueryRow(ctx, q, args...).Scan(&out.Outcome, &out.Replayed, &out.IssuanceID, &out.Endpoint.ID, &out.Endpoint.EndpointNo, &out.Endpoint.MerchantID, &out.Endpoint.StoreID, &out.Endpoint.URL, &out.Endpoint.Description, &out.Endpoint.Status, &out.Endpoint.IsDefault, &out.Endpoint.SecretVersion, &out.Endpoint.Version, &created, &updated)
	if err != nil {
		return webhookendpoint.RepositoryResult{}, dbError(ctx, op, err)
	}
	out.Endpoint.CreatedAt = created.UTC()
	out.Endpoint.UpdatedAt = updated.UTC()
	if !validResult(out, expectedIssuance) {
		return webhookendpoint.RepositoryResult{}, webhookendpoint.ErrUnavailable
	}
	return out, nil
}
func (r *Repository) scanEndpoint(ctx context.Context, op, q string, args ...any) (webhookendpoint.Endpoint, error) {
	var e webhookendpoint.Endpoint
	var created, updated time.Time
	err := r.queryer.QueryRow(ctx, q, args...).Scan(&e.ID, &e.EndpointNo, &e.MerchantID, &e.StoreID, &e.URL, &e.Description, &e.Status, &e.IsDefault, &e.SecretVersion, &e.Version, &created, &updated)
	if err != nil {
		return webhookendpoint.Endpoint{}, dbError(ctx, op, err)
	}
	e.CreatedAt = created.UTC()
	e.UpdatedAt = updated.UTC()
	if !validEndpoint(e) {
		return webhookendpoint.Endpoint{}, webhookendpoint.ErrUnavailable
	}
	return e, nil
}
func validResult(r webhookendpoint.RepositoryResult, expected string) bool {
	if !validEndpoint(r.Endpoint) {
		return false
	}
	switch r.Outcome {
	case webhookendpoint.ResultCreated, webhookendpoint.ResultRotated:
		return !r.Replayed && r.IssuanceID != "" && r.IssuanceID == expected
	case webhookendpoint.ResultReplayed:
		return r.Replayed && r.IssuanceID == ""
	case webhookendpoint.ResultActivated, webhookendpoint.ResultDisabled:
		return !r.Replayed && r.IssuanceID == ""
	default:
		return false
	}
}
func validEndpoint(e webhookendpoint.Endpoint) bool {
	return e.ID != "" && e.EndpointNo != "" && e.MerchantID != "" && e.StoreID != "" && e.URL != "" && (e.Status == webhookendpoint.StatusPendingVerify || e.Status == webhookendpoint.StatusActive || e.Status == webhookendpoint.StatusDisabled) && e.SecretVersion > 0 && e.Version > 0 && !e.CreatedAt.IsZero() && !e.UpdatedAt.IsZero()
}
func normalizedHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", err
	}
	return strings.ToLower(u.Hostname()), nil
}
func usable(r *Repository, ctx context.Context) bool {
	return r != nil && !isNil(r.queryer) && ctx != nil
}
func isNil(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	}
	return false
}
func dbError(ctx context.Context, op string, err error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return webhookendpoint.ErrConflict
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505", "W2V01", "W2S01", "W2E01", "W2R01", "42501":
			return fmt.Errorf("%w: %s", webhookendpoint.ErrConflict, op)
		}
		if transient(pe.Code) {
			return fmt.Errorf("%w: %s", webhookendpoint.ErrUnavailable, op)
		}
		return fmt.Errorf("%w: %s", webhookendpoint.ErrUnavailable, op)
	}
	var ne net.Error
	if pgconn.SafeToRetry(err) || pgconn.Timeout(err) || errors.As(err, &ne) || errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %s", webhookendpoint.ErrUnavailable, op)
	}
	return fmt.Errorf("%w: %s", webhookendpoint.ErrUnavailable, op)
}
func transient(c string) bool {
	return strings.HasPrefix(c, "08") || strings.HasPrefix(c, "53") || c == "40001" || c == "40P01" || strings.HasPrefix(c, "57")
}
