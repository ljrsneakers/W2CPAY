package discoveryrecovery

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	RoleRequester  = "w2cpay_discovery_recovery_requester"
	RoleSecurity   = "w2cpay_discovery_recovery_security"
	RoleOperations = "w2cpay_discovery_recovery_operations"
	RoleExecutor   = "w2cpay_discovery_recovery_executor"
)

type Client struct{ pool *pgxpool.Pool }

func Open(ctx context.Context, dsn []byte) (*Client, error) {
	cfg, err := pgxpool.ParseConfig(string(dsn))
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	cfg.MaxConns = 1
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.ConnConfig.RuntimeParams["application_name"] = "w2cpay/discovery-recovery"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("database unavailable")
	}
	return &Client{pool: pool}, nil
}

func (c *Client) Close() {
	if c != nil && c.pool != nil {
		c.pool.Close()
	}
}

func (c *Client) boundary(ctx context.Context, expectedDB, role string) error {
	if c == nil || c.pool == nil {
		return errors.New("database capability boundary rejected")
	}
	var prepared int
	var database, session, current string
	var member bool
	err := c.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,current_database()::text,session_user::text,current_user::text,pg_has_role(session_user,$1,'MEMBER')`, role).Scan(&prepared, &database, &session, &current, &member)
	if err != nil || prepared != 0 || database != expectedDB || session == "" || session != current || !member {
		return errors.New("database capability boundary rejected")
	}
	return nil
}

type RequestInput struct {
	BlockedPromotionID, ReplayAggregationID, ActivationAttestationID string
	ContainmentAssessmentID                                          *string
	Reason                                                           string
	Evidence, Idempotency                                            Digest
	TTL                                                              int
}

func (in RequestInput) Validate() error {
	if _, err := ParseUUID(in.BlockedPromotionID); err != nil {
		return errors.New("invalid discovery recovery request")
	}
	if _, err := ParseUUID(in.ReplayAggregationID); err != nil {
		return errors.New("invalid discovery recovery request")
	}
	if _, err := ParseUUID(in.ActivationAttestationID); err != nil {
		return errors.New("invalid discovery recovery request")
	}
	if in.ContainmentAssessmentID == nil {
		return errors.New("invalid discovery recovery request")
	}
	if _, err := ParseUUID(*in.ContainmentAssessmentID); err != nil {
		return errors.New("invalid discovery recovery request")
	}
	if _, err := ParseReason(in.Reason); err != nil || in.Evidence == (Digest{}) || in.Idempotency == (Digest{}) || in.TTL < 300 || in.TTL > 86400 {
		return errors.New("invalid discovery recovery request")
	}
	return nil
}

type RequestResult struct {
	Operation  string `json:"operation"`
	RequestID  string `json:"request_id"`
	Status     string `json:"status"`
	Generation int64  `json:"generation"`
	ExpiresAt  string `json:"expires_at"`
	MutationEnvelope
}

func (c *Client) Request(ctx context.Context, expectedDB string, in RequestInput) (RequestResult, error) {
	if _, err := ParseDatabase(expectedDB); err != nil {
		return RequestResult{}, err
	}
	if err := in.Validate(); err != nil {
		return RequestResult{}, err
	}
	if err := c.boundary(ctx, expectedDB, RoleRequester); err != nil {
		return RequestResult{}, err
	}
	var out RequestResult
	var expires time.Time
	err := c.pool.QueryRow(ctx, `SELECT result_request_id::text,result_status,result_generation,result_expires_at FROM chain.request_blocked_promotion_recovery_v2($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::text,$6::bytea,$7::bytea,$8::integer)`, in.BlockedPromotionID, in.ReplayAggregationID, in.ActivationAttestationID, *in.ContainmentAssessmentID, in.Reason, in.Evidence[:], in.Idempotency[:], in.TTL).Scan(&out.RequestID, &out.Status, &out.Generation, &expires)
	if err != nil {
		return RequestResult{}, errors.New("discovery recovery request rejected")
	}
	if !uuidPattern.MatchString(out.RequestID) || out.Generation < 1 || !validRequestStatus(out.Status) || ((out.Status == "PENDING_APPROVALS" || out.Status == "APPROVED") && !expires.After(time.Now())) {
		return RequestResult{}, errors.New("invalid discovery recovery request response")
	}
	out.Operation = "REQUEST_V2"
	out.ExpiresAt = expires.UTC().Format(time.RFC3339Nano)
	out.MutationEnvelope = NoMoneyMutation()
	return out, nil
}

type DecisionResult struct {
	Operation  string `json:"operation"`
	RequestID  string `json:"request_id"`
	Status     string `json:"status"`
	Generation int64  `json:"generation"`
	MutationEnvelope
}

func (c *Client) Decide(ctx context.Context, expectedDB, role, operation, request, decision, reason string, evidence, idem Digest) (DecisionResult, error) {
	if _, err := ParseDatabase(expectedDB); err != nil {
		return DecisionResult{}, err
	}
	if _, err := ParseUUID(request); err != nil {
		return DecisionResult{}, err
	}
	if _, err := ParseReason(reason); err != nil || (decision != "APPROVE" && decision != "REJECT") || evidence == (Digest{}) || idem == (Digest{}) {
		return DecisionResult{}, errors.New("invalid recovery decision")
	}
	if role != RoleSecurity && role != RoleOperations {
		return DecisionResult{}, errors.New("invalid recovery approval role")
	}
	if err := c.boundary(ctx, expectedDB, role); err != nil {
		return DecisionResult{}, err
	}
	var out DecisionResult
	err := c.pool.QueryRow(ctx, `SELECT result_request_id::text,result_status,result_generation FROM chain.decide_blocked_promotion_recovery_v2($1::uuid,$2::varchar,$3::text,$4::bytea,$5::bytea)`, request, decision, reason, evidence[:], idem[:]).Scan(&out.RequestID, &out.Status, &out.Generation)
	if err != nil {
		return DecisionResult{}, errors.New("discovery recovery decision rejected")
	}
	if out.RequestID != request || out.Generation < 1 || !validRequestStatus(out.Status) {
		return DecisionResult{}, errors.New("invalid discovery recovery decision response")
	}
	out.Operation = operation
	out.MutationEnvelope = NoMoneyMutation()
	return out, nil
}

type ExecuteResult struct {
	Operation           string `json:"operation"`
	RequestID           string `json:"request_id"`
	Status              string `json:"status"`
	BlockedStatus       string `json:"blocked_promotion_status"`
	ReplayAggregationID string `json:"replay_aggregation_id"`
	MutationEnvelope
}

func (c *Client) Execute(ctx context.Context, expectedDB, request string, evidence, idem Digest) (ExecuteResult, error) {
	if _, err := ParseDatabase(expectedDB); err != nil {
		return ExecuteResult{}, err
	}
	if _, err := ParseUUID(request); err != nil || evidence == (Digest{}) || idem == (Digest{}) {
		return ExecuteResult{}, errors.New("invalid recovery execution")
	}
	if err := c.boundary(ctx, expectedDB, RoleExecutor); err != nil {
		return ExecuteResult{}, err
	}
	var out ExecuteResult
	err := c.pool.QueryRow(ctx, `SELECT result_request_id::text,result_status,result_blocked_promotion_status,result_replay_aggregation_id::text FROM chain.execute_blocked_promotion_recovery_v2($1::uuid,$2::bytea,$3::bytea)`, request, evidence[:], idem[:]).Scan(&out.RequestID, &out.Status, &out.BlockedStatus, &out.ReplayAggregationID)
	if err != nil {
		return ExecuteResult{}, errors.New("discovery recovery execution rejected")
	}
	if out.RequestID != request || out.Status != "EXECUTED" || out.BlockedStatus != "ABANDONED" || !uuidPattern.MatchString(out.ReplayAggregationID) {
		return ExecuteResult{}, errors.New("invalid discovery recovery execution response")
	}
	out.Operation = "EXECUTE_V2"
	out.MutationEnvelope = NoMoneyMutation()
	return out, nil
}

type StatusResult struct {
	RequestID               string `json:"request_id"`
	Status                  string `json:"status"`
	Generation              int64  `json:"generation"`
	BlockedPromotionID      string `json:"blocked_promotion_id"`
	BlockedStatus           string `json:"blocked_promotion_status"`
	ReplayAggregationID     string `json:"replay_aggregation_id"`
	ReplayStatus            string `json:"replay_aggregation_status"`
	ActivationAttestationID string `json:"activation_attestation_id"`
	SecurityApproved        bool   `json:"security_approved"`
	OperationsApproved      bool   `json:"operations_approved"`
	Executed                bool   `json:"executed"`
	ExpiresAt               string `json:"expires_at"`
	MutationEnvelope
}

func (c *Client) Status(ctx context.Context, expectedDB, role, request string) (StatusResult, error) {
	if _, err := ParseDatabase(expectedDB); err != nil {
		return StatusResult{}, err
	}
	if _, err := ParseUUID(request); err != nil {
		return StatusResult{}, err
	}
	if role != RoleRequester && role != RoleSecurity && role != RoleOperations && role != RoleExecutor {
		return StatusResult{}, errors.New("invalid recovery status role")
	}
	if err := c.boundary(ctx, expectedDB, role); err != nil {
		return StatusResult{}, err
	}
	var o StatusResult
	var expires time.Time
	err := c.pool.QueryRow(ctx, `SELECT request_id::text,status,generation,blocked_promotion_id::text,blocked_promotion_status,replay_aggregation_id::text,replay_aggregation_status,activation_attestation_id::text,security_approved,operations_approved,executed,expires_at FROM chain.blocked_promotion_recovery_status_v2($1::uuid)`, request).Scan(&o.RequestID, &o.Status, &o.Generation, &o.BlockedPromotionID, &o.BlockedStatus, &o.ReplayAggregationID, &o.ReplayStatus, &o.ActivationAttestationID, &o.SecurityApproved, &o.OperationsApproved, &o.Executed, &expires)
	if err != nil {
		return StatusResult{}, errors.New("discovery recovery status unavailable")
	}
	if o.RequestID != request || o.Generation < 1 || !validRequestStatus(o.Status) || !uuidPattern.MatchString(o.BlockedPromotionID) || !uuidPattern.MatchString(o.ReplayAggregationID) || !uuidPattern.MatchString(o.ActivationAttestationID) {
		return StatusResult{}, errors.New("invalid discovery recovery status response")
	}
	o.ExpiresAt = expires.UTC().Format(time.RFC3339Nano)
	o.MutationEnvelope = NoMoneyMutation()
	return o, nil
}

func validRequestStatus(v string) bool {
	switch v {
	case "PENDING_APPROVALS", "APPROVED", "REJECTED", "EXPIRED", "EXECUTED":
		return true
	}
	return false
}
