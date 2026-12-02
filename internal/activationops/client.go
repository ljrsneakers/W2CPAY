package activationops

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
	"time"
)

type Client struct{ pool *pgxpool.Pool }

func Open(ctx context.Context, dsn []byte) (*Client, error) {
	cfg, err := pgxpool.ParseConfig(string(dsn))
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	cfg.MaxConns = 1
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.ConnConfig.RuntimeParams["application_name"] = "w2cpay/activation-operations"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("database unavailable")
	}
	return &Client{pool}, nil
}
func (c *Client) Close() {
	if c != nil && c.pool != nil {
		c.pool.Close()
	}
}
func (c *Client) boundary(ctx context.Context, role string) error {
	var prepared int
	var session, current string
	var member bool
	if err := c.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text,pg_has_role(session_user,$1,'MEMBER')`, role).Scan(&prepared, &session, &current, &member); err != nil || prepared != 0 || session == "" || session != current || !member {
		return errors.New("database capability boundary rejected")
	}
	return nil
}

type RequestInput struct {
	GroupA, ManifestA, GroupB, ManifestB                                                        string
	LegalA, LegalB, CloudA, CloudB, BackendA, BackendB, Infrastructure, TestReport, Idempotency Digest
	ASNA, ASNB                                                                                  int64
	RegionA, RegionB, IPA, IPB                                                                  string
	TTL                                                                                         int
}
type RequestResult struct {
	Operation  string `json:"operation"`
	RequestID  string `json:"request_id"`
	Status     string `json:"status"`
	ValidUntil string `json:"valid_until"`
}

func (c *Client) Request(ctx context.Context, in RequestInput) (RequestResult, error) {
	if err := c.boundary(ctx, "w2cpay_activation_requester"); err != nil {
		return RequestResult{}, err
	}
	var out RequestResult
	var until time.Time
	err := c.pool.QueryRow(ctx, `SELECT result_request_id::text,result_status,result_valid_until FROM chain.request_production_activation_v1($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::bytea,$6::bytea,$7::bigint,$8::bigint,$9::bytea,$10::bytea,$11::varchar,$12::varchar,$13::inet,$14::inet,$15::bytea,$16::bytea,$17::bytea,$18::bytea,$19::bytea,$20::integer)`, in.GroupA, in.ManifestA, in.GroupB, in.ManifestB, in.LegalA[:], in.LegalB[:], in.ASNA, in.ASNB, in.CloudA[:], in.CloudB[:], in.RegionA, in.RegionB, in.IPA, in.IPB, in.BackendA[:], in.BackendB[:], in.Infrastructure[:], in.TestReport[:], in.Idempotency[:], in.TTL).Scan(&out.RequestID, &out.Status, &until)
	if err != nil {
		return RequestResult{}, errors.New("activation request rejected")
	}
	if !uuidPattern.MatchString(out.RequestID) || (out.Status != "PENDING" && out.Status != "ATTESTED" && out.Status != "EXPIRED" && out.Status != "REJECTED") {
		return RequestResult{}, errors.New("invalid activation request response")
	}
	out.Operation = "REQUEST"
	out.ValidUntil = until.UTC().Format(time.RFC3339Nano)
	return out, nil
}

type DecisionResult struct {
	Operation     string  `json:"operation"`
	Status        string  `json:"status"`
	AttestationID *string `json:"attestation_id"`
}

func (c *Client) Approve(ctx context.Context, role, operation, request, reason string, evidence Digest) (DecisionResult, error) {
	if err := c.boundary(ctx, role); err != nil {
		return DecisionResult{}, err
	}
	var out DecisionResult
	err := c.pool.QueryRow(ctx, `SELECT result_status,result_attestation_id::text FROM chain.decide_production_activation_v1($1::uuid,'APPROVE',$2::text,$3::bytea)`, request, reason, evidence[:]).Scan(&out.Status, &out.AttestationID)
	if err != nil {
		return DecisionResult{}, errors.New("activation approval rejected")
	}
	if out.Status != "PENDING" && out.Status != "ATTESTED" && out.Status != "REJECTED" && out.Status != "EXPIRED" {
		return DecisionResult{}, errors.New("invalid activation approval response")
	}
	if out.AttestationID != nil && !uuidPattern.MatchString(*out.AttestationID) {
		return DecisionResult{}, errors.New("invalid activation attestation response")
	}
	out.Operation = operation
	return out, nil
}

type HealthResult struct {
	Operation        string  `json:"operation"`
	AttestationID    string  `json:"attestation_id"`
	Status           string  `json:"status"`
	ValidUntil       string  `json:"valid_until"`
	RemainingSeconds int64   `json:"remaining_seconds"`
	RevokedAt        *string `json:"revoked_at"`
}
type VerifyResult struct {
	Operation                   string `json:"operation"`
	AttestationID               string `json:"attestation_id"`
	RequestID                   string `json:"request_id"`
	RequestFingerprintSHA256    string `json:"request_fingerprint_sha256"`
	ValidUntil                  string `json:"valid_until"`
	ProviderGroupAID            string `json:"provider_group_a_id"`
	ProviderManifestAID         string `json:"provider_manifest_a_id"`
	ProviderGroupAConfigVersion int32  `json:"provider_group_a_config_version"`
	ProviderGroupBID            string `json:"provider_group_b_id"`
	ProviderManifestBID         string `json:"provider_manifest_b_id"`
	ProviderGroupBConfigVersion int32  `json:"provider_group_b_config_version"`
}

func (c *Client) Verify(ctx context.Context, id string, request, test Digest) (VerifyResult, error) {
	if err := c.boundary(ctx, "w2cpay_activation_verifier"); err != nil {
		return VerifyResult{}, err
	}
	var out VerifyResult
	var returned []byte
	var sec, ops string
	var until time.Time
	err := c.pool.QueryRow(ctx, `SELECT result_attestation_id::text,result_request_id::text,result_request_fingerprint_sha256,result_security_approval_id::text,result_operations_approval_id::text,result_valid_until,result_provider_group_a_id::text,result_provider_manifest_a_id::text,result_provider_group_a_config_version,result_provider_group_b_id::text,result_provider_manifest_b_id::text,result_provider_group_b_config_version FROM chain.verify_production_activation_v1($1::uuid,$2::bytea,$3::bytea)`, id, request[:], test[:]).Scan(&out.AttestationID, &out.RequestID, &returned, &sec, &ops, &until, &out.ProviderGroupAID, &out.ProviderManifestAID, &out.ProviderGroupAConfigVersion, &out.ProviderGroupBID, &out.ProviderManifestBID, &out.ProviderGroupBConfigVersion)
	if err != nil {
		return VerifyResult{}, errors.New("activation verification rejected")
	}
	if out.AttestationID != id || len(returned) != 32 || !equalBytes(returned, request[:]) || !uuidPattern.MatchString(out.RequestID) || !uuidPattern.MatchString(sec) || !uuidPattern.MatchString(ops) || out.ProviderGroupAConfigVersion < 1 || out.ProviderGroupBConfigVersion < 1 || !until.After(time.Now()) {
		return VerifyResult{}, errors.New("invalid activation verification response")
	}
	out.Operation = "VERIFY"
	out.RequestFingerprintSHA256 = hex.EncodeToString(returned)
	out.ValidUntil = until.UTC().Format(time.RFC3339Nano)
	return out, nil
}
func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var result byte
	for i := range a {
		result |= a[i] ^ b[i]
	}
	return result == 0
}

func (c *Client) Health(ctx context.Context, id string) (HealthResult, error) {
	if err := c.boundary(ctx, "w2cpay_activation_verifier"); err != nil {
		return HealthResult{}, err
	}
	var out HealthResult
	var until time.Time
	var revoked *time.Time
	err := c.pool.QueryRow(ctx, `SELECT result_attestation_id::text,result_status,result_valid_until,result_remaining_seconds,result_revoked_at FROM chain.production_activation_health_v1($1::uuid)`, id).Scan(&out.AttestationID, &out.Status, &until, &out.RemainingSeconds, &revoked)
	if err != nil {
		return HealthResult{}, errors.New("activation health unavailable")
	}
	if out.AttestationID != id || (out.Status != "ACTIVE" && out.Status != "EXPIRING" && out.Status != "INVALIDATED" && out.Status != "EXPIRED" && out.Status != "REVOKED") {
		return HealthResult{}, errors.New("invalid activation health response")
	}
	out.Operation = "EXPORT_STATUS"
	out.ValidUntil = until.UTC().Format(time.RFC3339Nano)
	if revoked != nil {
		s := revoked.UTC().Format(time.RFC3339Nano)
		out.RevokedAt = &s
	}
	return out, nil
}

type RevokeResult struct {
	Operation    string `json:"operation"`
	RevocationID string `json:"revocation_id"`
	Status       string `json:"status"`
	RevokedAt    string `json:"revoked_at"`
}

func (c *Client) Revoke(ctx context.Context, id, reason string, evidence, idempotency Digest) (RevokeResult, error) {
	if err := c.boundary(ctx, "w2cpay_activation_revoker"); err != nil {
		return RevokeResult{}, err
	}
	var out RevokeResult
	var at time.Time
	err := c.pool.QueryRow(ctx, `SELECT result_revocation_id::text,result_status,result_revoked_at FROM chain.revoke_production_activation_v1($1::uuid,$2::text,$3::bytea,$4::bytea)`, id, reason, evidence[:], idempotency[:]).Scan(&out.RevocationID, &out.Status, &at)
	if err != nil {
		return RevokeResult{}, errors.New("activation revocation rejected")
	}
	if !uuidPattern.MatchString(out.RevocationID) || out.Status != "REVOKED" {
		return RevokeResult{}, errors.New("invalid activation revocation response")
	}
	out.Operation = "REVOKE"
	out.RevokedAt = at.UTC().Format(time.RFC3339Nano)
	return out, nil
}
