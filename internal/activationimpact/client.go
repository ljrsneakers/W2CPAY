package activationimpact

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationops"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Range struct{ From, Through int64 }

func ParseReason(value string) (string, error) {
	value = strings.TrimSpace(value)
	if count := utf8.RuneCountInString(value); !utf8.ValidString(value) || count < 16 || count > 512 {
		return "", errors.New("invalid impact reason")
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return "", errors.New("invalid impact reason")
		}
	}
	return value, nil
}

func ParseRange(from, through uint64) (Range, error) {
	if through < from || through > math.MaxInt64 || through-from > 1_000_000 {
		return Range{}, errors.New("invalid block range")
	}
	return Range{int64(from), int64(through)}, nil
}

type Client struct{ pool *pgxpool.Pool }

func Open(ctx context.Context, dsn []byte) (*Client, error) {
	cfg, err := pgxpool.ParseConfig(string(dsn))
	if err != nil {
		return nil, errors.New("invalid impact database configuration")
	}
	cfg.MaxConns = 1
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.ConnConfig.RuntimeParams["application_name"] = "w2cpay/activation-impact"
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("impact database unavailable")
	}
	return &Client{p}, nil
}
func (c *Client) Close() {
	if c != nil && c.pool != nil {
		c.pool.Close()
	}
}
func (c *Client) boundary(ctx context.Context, roles ...string) error {
	var prepared int
	var session, current string
	var member bool
	for _, role := range roles {
		var m bool
		if err := c.pool.QueryRow(ctx, `SELECT pg_has_role(session_user,$1,'MEMBER')`, role).Scan(&m); err == nil && m {
			member = true
			break
		}
	}
	if err := c.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text`).Scan(&prepared, &session, &current); err != nil || prepared != 0 || session == "" || session != current || !member {
		return errors.New("impact capability boundary rejected")
	}
	return nil
}

type PreviewResult struct {
	Operation                               string `json:"operation"`
	AttestationID                           string `json:"attestation_id"`
	RevocationID                            string `json:"revocation_id"`
	EffectiveFromBlock                      int64  `json:"effective_from_block"`
	EffectiveThroughBlock                   int64  `json:"effective_through_block"`
	ImpactedTransactionCount                int64  `json:"impacted_transaction_count"`
	AmbiguousCandidateCount                 int64  `json:"ambiguous_candidate_count"`
	ImpactedInvoiceCount                    int64  `json:"impacted_invoice_count"`
	HoldRequiredCount                       int64  `json:"hold_required_count"`
	DeliveredUnacknowledgedRiskCount        int64  `json:"delivered_unacknowledged_risk_count"`
	AcknowledgedExternalActionRequiredCount int64  `json:"acknowledged_external_action_required_count"`
}

func (c *Client) Preview(ctx context.Context, id string, r Range) (PreviewResult, error) {
	if err := c.boundary(ctx, "w2cpay_activation_impact_assessor"); err != nil {
		return PreviewResult{}, err
	}
	var o PreviewResult
	err := c.pool.QueryRow(ctx, `SELECT attestation_id::text,revocation_id::text,effective_from_block,effective_through_block,impacted_transaction_count,ambiguous_candidate_count,impacted_invoice_count,hold_required_count,delivered_unacknowledged_risk_count,acknowledged_external_action_required_count FROM chain.preview_revoked_activation_impact_v1($1::uuid,$2::bigint,$3::bigint)`, id, r.From, r.Through).Scan(&o.AttestationID, &o.RevocationID, &o.EffectiveFromBlock, &o.EffectiveThroughBlock, &o.ImpactedTransactionCount, &o.AmbiguousCandidateCount, &o.ImpactedInvoiceCount, &o.HoldRequiredCount, &o.DeliveredUnacknowledgedRiskCount, &o.AcknowledgedExternalActionRequiredCount)
	if err != nil {
		return PreviewResult{}, errors.New("impact preview rejected")
	}
	_, revocationErr := activationops.ParseUUID(o.RevocationID)
	if o.AttestationID != id || revocationErr != nil || o.EffectiveFromBlock != r.From || o.EffectiveThroughBlock != r.Through || invalidCounts(o.ImpactedTransactionCount, o.AmbiguousCandidateCount, o.ImpactedInvoiceCount, o.HoldRequiredCount, o.DeliveredUnacknowledgedRiskCount, o.AcknowledgedExternalActionRequiredCount) {
		return PreviewResult{}, errors.New("invalid impact preview contract")
	}
	o.Operation = "PREVIEW"
	return o, nil
}

type AssessmentResult struct {
	Operation               string `json:"operation"`
	AssessmentID            string `json:"assessment_id"`
	Status                  string `json:"status"`
	TransactionCount        int64  `json:"transaction_count"`
	AmbiguousCandidateCount int64  `json:"ambiguous_candidate_count"`
	InvoiceCount            int64  `json:"invoice_count"`
}

func (c *Client) Assess(ctx context.Context, id string, r Range, reason string, evidence, idem activationops.Digest) (AssessmentResult, error) {
	if err := c.boundary(ctx, "w2cpay_activation_impact_assessor"); err != nil {
		return AssessmentResult{}, err
	}
	var o AssessmentResult
	err := c.pool.QueryRow(ctx, `SELECT assessment_id::text,status,transaction_count,ambiguous_candidate_count,invoice_count FROM chain.create_revoked_activation_impact_assessment_v1($1::uuid,$2::bigint,$3::bigint,$4::text,$5::bytea,$6::bytea)`, id, r.From, r.Through, reason, evidence[:], idem[:]).Scan(&o.AssessmentID, &o.Status, &o.TransactionCount, &o.AmbiguousCandidateCount, &o.InvoiceCount)
	if err != nil {
		return AssessmentResult{}, errors.New("impact assessment rejected")
	}
	if _, err = activationops.ParseUUID(o.AssessmentID); err != nil || o.Status != "PENDING_APPROVAL" || invalidCounts(o.TransactionCount, o.AmbiguousCandidateCount, o.InvoiceCount) {
		return AssessmentResult{}, errors.New("invalid impact assessment contract")
	}
	o.Operation = "ASSESS"
	return o, nil
}

type ContainmentResult struct {
	Operation                               string `json:"operation"`
	AssessmentID                            string `json:"assessment_id"`
	Status                                  string `json:"status"`
	AmbiguousCandidateCount                 int64  `json:"ambiguous_candidate_count"`
	HoldRequiredCount                       int64  `json:"hold_required_count"`
	DeliveredUnacknowledgedRiskCount        int64  `json:"delivered_unacknowledged_risk_count"`
	AcknowledgedExternalActionRequiredCount int64  `json:"acknowledged_external_action_required_count"`
	ApprovedAt                              string `json:"approved_at"`
}

func (c *Client) Contain(ctx context.Context, id, decision, reason string, evidence, idem activationops.Digest) (ContainmentResult, error) {
	if decision != "APPROVE" && decision != "REJECT" {
		return ContainmentResult{}, errors.New("invalid containment decision")
	}
	if err := c.boundary(ctx, "w2cpay_activation_impact_approver"); err != nil {
		return ContainmentResult{}, err
	}
	var o ContainmentResult
	var at time.Time
	err := c.pool.QueryRow(ctx, `SELECT assessment_id::text,status,ambiguous_candidate_count,hold_required_count,delivered_unacknowledged_risk_count,acknowledged_external_action_required_count,approved_at FROM chain.approve_revoked_activation_impact_v1($1::uuid,$2::text,$3::text,$4::bytea,$5::bytea)`, id, decision, reason, evidence[:], idem[:]).Scan(&o.AssessmentID, &o.Status, &o.AmbiguousCandidateCount, &o.HoldRequiredCount, &o.DeliveredUnacknowledgedRiskCount, &o.AcknowledgedExternalActionRequiredCount, &at)
	if err != nil {
		return ContainmentResult{}, errors.New("containment rejected")
	}
	if o.AssessmentID != id || (o.Status != "CONTAINED" && o.Status != "REJECTED") || invalidCounts(o.AmbiguousCandidateCount, o.HoldRequiredCount, o.DeliveredUnacknowledgedRiskCount, o.AcknowledgedExternalActionRequiredCount) {
		return ContainmentResult{}, errors.New("invalid containment contract")
	}
	o.Operation = "CONTAIN"
	o.ApprovedAt = at.UTC().Format(time.RFC3339Nano)
	return o, nil
}

type StatusItem struct {
	AttestationID                           string  `json:"attestation_id"`
	RevocationID                            string  `json:"revocation_id"`
	AssessmentID                            string  `json:"assessment_id"`
	Status                                  string  `json:"status"`
	ScopeFromBlock                          int64   `json:"scope_from_block"`
	ScopeThroughBlock                       int64   `json:"scope_through_block"`
	TransactionCount                        int64   `json:"transaction_count"`
	AmbiguousCandidateCount                 int64   `json:"ambiguous_candidate_count"`
	InvoiceCount                            int64   `json:"invoice_count"`
	HoldRequiredCount                       int64   `json:"hold_required_count"`
	DeliveredUnacknowledgedRiskCount        int64   `json:"delivered_unacknowledged_risk_count"`
	AcknowledgedExternalActionRequiredCount int64   `json:"acknowledged_external_action_required_count"`
	CreatedAt                               string  `json:"created_at"`
	ApprovedAt                              *string `json:"approved_at"`
}
type StatusResult struct {
	Operation string       `json:"operation"`
	Items     []StatusItem `json:"items"`
}

func (c *Client) Status(ctx context.Context, id string) (StatusResult, error) {
	if err := c.boundary(ctx, "w2cpay_activation_impact_assessor", "w2cpay_activation_impact_approver", "w2cpay_activation_verifier"); err != nil {
		return StatusResult{}, err
	}
	rows, err := c.pool.Query(ctx, `SELECT attestation_id::text,revocation_id::text,assessment_id::text,status,scope_from_block,scope_through_block,transaction_count,ambiguous_candidate_count,invoice_count,hold_required_count,delivered_unacknowledged_risk_count,acknowledged_external_action_required_count,created_at,approved_at FROM chain.production_activation_impact_status_v1($1::uuid)`, id)
	if err != nil {
		return StatusResult{}, errors.New("impact status unavailable")
	}
	defer rows.Close()
	out := StatusResult{Operation: "STATUS", Items: []StatusItem{}}
	for rows.Next() {
		if len(out.Items) >= 1000 {
			return StatusResult{}, errors.New("impact status exceeds output bound")
		}
		var x StatusItem
		var created time.Time
		var approved *time.Time
		if err = rows.Scan(&x.AttestationID, &x.RevocationID, &x.AssessmentID, &x.Status, &x.ScopeFromBlock, &x.ScopeThroughBlock, &x.TransactionCount, &x.AmbiguousCandidateCount, &x.InvoiceCount, &x.HoldRequiredCount, &x.DeliveredUnacknowledgedRiskCount, &x.AcknowledgedExternalActionRequiredCount, &created, &approved); err != nil {
			return StatusResult{}, errors.New("invalid impact status row")
		}
		_, revocationErr := activationops.ParseUUID(x.RevocationID)
		_, assessmentErr := activationops.ParseUUID(x.AssessmentID)
		if x.AttestationID != id || revocationErr != nil || assessmentErr != nil || x.ScopeFromBlock < 0 || x.ScopeThroughBlock < x.ScopeFromBlock || x.ScopeThroughBlock-x.ScopeFromBlock > 1_000_000 || (x.Status != "PENDING_APPROVAL" && x.Status != "CONTAINED" && x.Status != "REJECTED") || invalidCounts(x.TransactionCount, x.AmbiguousCandidateCount, x.InvoiceCount, x.HoldRequiredCount, x.DeliveredUnacknowledgedRiskCount, x.AcknowledgedExternalActionRequiredCount) {
			return StatusResult{}, errors.New("invalid impact status contract")
		}
		x.CreatedAt = created.UTC().Format(time.RFC3339Nano)
		if (x.Status == "PENDING_APPROVAL" && approved != nil) || (x.Status != "PENDING_APPROVAL" && approved == nil) {
			return StatusResult{}, errors.New("invalid impact decision timestamp")
		}
		if approved != nil {
			s := approved.UTC().Format(time.RFC3339Nano)
			x.ApprovedAt = &s
		}
		out.Items = append(out.Items, x)
	}
	if err = rows.Err(); err != nil {
		return StatusResult{}, errors.New("impact status stream failed")
	}
	return out, nil
}
func invalidCounts(values ...int64) bool {
	for _, v := range values {
		if v < 0 {
			return true
		}
	}
	return false
}
