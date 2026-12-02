package tenant

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// PostgresAdminWebhookEndpointSupport keeps public tenant authorization and
// verification evidence behind reviewed database functions. It never reads
// webhook tables directly.
type PostgresAdminWebhookEndpointSupport struct{ q adminWriteRowQuerier }

func NewPostgresAdminWebhookEndpointSupport(q adminWriteRowQuerier) (*PostgresAdminWebhookEndpointSupport, error) {
	if isNilDependency(q) {
		return nil, ErrUnavailable
	}
	return &PostgresAdminWebhookEndpointSupport{q: q}, nil
}

func (p *PostgresAdminWebhookEndpointSupport) ResolveParent(ctx context.Context, scope AuthorizationScope, merchantNo, storeNo string) (AdminWebhookEndpointParent, error) {
	if p == nil || isNilDependency(p.q) {
		return AdminWebhookEndpointParent{}, ErrUnavailable
	}
	if e := validateRepositoryCommand(ctx, scope, validateMerchantNo(merchantNo) && validateStoreNo(storeNo), 1); e != nil {
		return AdminWebhookEndpointParent{}, e
	}
	var out AdminWebhookEndpointParent
	e := p.q.QueryRow(ctx, `SELECT merchant.id::text,store.id::text,merchant.merchant_no,store.store_no,merchant.status,store.status FROM merchant.merchants merchant JOIN merchant.stores store ON store.merchant_id=merchant.id WHERE merchant.merchant_no=$3 AND store.store_no=$4 AND ($1 OR merchant.id=ANY(($2::text[])::uuid[]))`, scope.PlatformAllowed, copyMerchantIDs(scope.MerchantIDs), merchantNo, storeNo).Scan(&out.MerchantID, &out.StoreID, &out.MerchantNo, &out.StoreNo, &out.MerchantStatus, &out.StoreStatus)
	if e != nil {
		return out, postgresReadError(ctx, e)
	}
	return out, nil
}

func (p *PostgresAdminWebhookEndpointSupport) RequestVerification(ctx context.Context, c AdminWebhookVerificationRequest) (AdminWebhookVerificationResult, error) {
	if p == nil || isNilDependency(p.q) || ctx == nil || c.TTL < 30*time.Second || c.TTL > 10*time.Minute {
		return AdminWebhookVerificationResult{}, ErrInvalidRequest
	}
	var outcome string
	var replay bool
	var attempt, endpointID, endpointNo, url, host string
	var version int64
	var expires time.Time
	e := p.q.QueryRow(ctx, `SELECT * FROM webhook.admin_request_endpoint_verification_v2($1::uuid,$2::varchar,$3::uuid,$4::uuid,$5::bigint,$6::bytea,$7::bytea,$8::bytea,$9::bytea,$10::integer,$11::integer,$12::uuid,$13::uuid,$14::text,$15::varchar,$16::bytea,$17::bytea,$18::bytea,$19::bytea,$20::inet,$21::varchar)`, c.AttemptID, c.EndpointNo, c.MerchantID, c.StoreID, c.EndpointVersion, c.URLDigest[:], c.ChallengeDigest[:], c.Ciphertext, c.Nonce, c.KeyVersion, int(c.TTL/time.Second), c.Security.UserID, c.Security.SessionID, c.Reason, c.Security.RequestID, c.Security.StepUpProofHash[:], c.Security.RawBodyHash[:], c.Security.IdempotencyKeyHash[:], c.Security.StepUpBindingHash[:], c.Security.ClientIP.String(), c.Security.UserAgent).Scan(&outcome, &replay, &attempt, &endpointID, &endpointNo, &version, &url, &host, &expires)
	if e != nil {
		return AdminWebhookVerificationResult{}, postgresAdminWebhookEndpointError(ctx, e)
	}
	if attempt == "" || endpointNo != c.EndpointNo || version != c.EndpointVersion || expires.IsZero() || endpointID == "" || url == "" || host == "" || outcome == "" {
		return AdminWebhookVerificationResult{}, ErrUnavailable
	}
	_ = replay
	return AdminWebhookVerificationResult{VerificationID: attempt, EndpointNo: endpointNo, Status: "PENDING"}, nil
}

func (p *PostgresAdminWebhookEndpointSupport) ResolveVerification(ctx context.Context, merchantID, storeID, endpointNo, attemptID string, expected int64) (AdminWebhookVerificationEvidence, error) {
	if p == nil || isNilDependency(p.q) || ctx == nil {
		return AdminWebhookVerificationEvidence{}, ErrInvalidRequest
	}
	var out AdminWebhookVerificationEvidence
	var proof, url []byte
	e := p.q.QueryRow(ctx, `SELECT * FROM webhook.resolve_verified_endpoint_v2($1::uuid,$2::uuid,$3::varchar,$4::uuid,$5::bigint)`, merchantID, storeID, endpointNo, attemptID, expected).Scan(&out.AttemptID, &out.EndpointNo, &proof, &url, &out.EndpointVersion, &out.VerifiedAt, &out.ExpiresAt)
	if e != nil {
		return out, postgresAdminWebhookEndpointError(ctx, e)
	}
	if len(proof) != 32 || len(url) != 32 {
		return out, ErrUnavailable
	}
	copy(out.ProofHash[:], proof)
	copy(out.URLHash[:], url)
	return out, nil
}

func postgresAdminWebhookEndpointError(ctx context.Context, e error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if e == pgx.ErrNoRows {
		return ErrNotFound
	}
	return ErrUnavailable
}

var _ AdminWebhookEndpointSupport = (*PostgresAdminWebhookEndpointSupport)(nil)
