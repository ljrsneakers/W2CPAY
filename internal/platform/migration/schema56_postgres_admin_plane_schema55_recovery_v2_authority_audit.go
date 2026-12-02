package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
)

const (
	schema56PostgresAdminPlaneRecoveryV2AuthorityAuditVersion  = "schema55-recovery-v2-authority-audit-v1"
	schema56PostgresAdminPlaneRecoveryV2AuthorityAuditDomain   = "w2cpay/schema56/admin-plane/schema55/recovery-v2-authority-audit/v1"
	schema56PostgresAdminPlaneRecoveryV2AuthorityAuditRawWidth = 8
)

var errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit = errors.New(
	"schema56 PostgreSQL admin-plane recovery V2 authority audit refused",
)

type schema56PostgresAdminPlaneRecoveryV2AuthorityAuditTransaction interface {
	loadRecoveryV2AuthorityRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// V1 recovery tables are deliberately absent from this query: legacy recovery
// is immutable historical evidence but can never authorize current recovery.
// Every V2 request must be terminal. An EXECUTED request additionally requires
// the exact dual-review, execution, audit trail, immutable anchors and resulting
// promotion/aggregation states produced by the V2 workflow.
func schema56PostgresAdminPlaneRecoveryV2AuthorityAuditSQL() string {
	return `
WITH decision_rollup AS (
	SELECT decision.request_id,decision.generation,
		count(*)::bigint AS decision_count,
		count(*) FILTER (WHERE decision.decision = 'APPROVE')::bigint AS approve_count,
		count(*) FILTER (WHERE decision.decision = 'REJECT')::bigint AS reject_count,
		count(*) FILTER (WHERE decision.duty = 'SECURITY_REVIEWER')::bigint AS security_count,
		count(*) FILTER (WHERE decision.duty = 'OPERATIONS_APPROVER')::bigint AS operations_count,
		(array_agg(decision.approver_user_id ORDER BY decision.id) FILTER (WHERE decision.duty = 'SECURITY_REVIEWER'))[1] AS security_user,
		(array_agg(decision.approver_user_id ORDER BY decision.id) FILTER (WHERE decision.duty = 'OPERATIONS_APPROVER'))[1] AS operations_user,
		(array_agg(decision.approver_login_role::text ORDER BY decision.id) FILTER (WHERE decision.duty = 'SECURITY_REVIEWER'))[1] AS security_role,
		(array_agg(decision.approver_login_role::text ORDER BY decision.id) FILTER (WHERE decision.duty = 'OPERATIONS_APPROVER'))[1] AS operations_role,
		count(*) FILTER (WHERE decision.request_fingerprint_sha256 <> public.digest(
			convert_to(concat_ws(':',decision.request_id,decision.generation,decision.duty,
				decision.decision,decision.reason),'UTF8') || decision.evidence_sha256,'sha256'
		))::bigint AS invalid_decision_count,
		jsonb_agg(to_jsonb(decision) ORDER BY decision.duty,decision.id) AS decision_evidence
	FROM chain.chain_discovery_recovery_decisions_v2 AS decision
	GROUP BY decision.request_id,decision.generation
), audit_rollup AS (
	SELECT audit.request_id,count(*)::bigint AS audit_count,
		count(*) FILTER (WHERE audit.event_type = 'REQUESTED')::bigint AS requested_count,
		count(*) FILTER (WHERE audit.event_type = 'SECURITY_APPROVED')::bigint AS security_approved_count,
		count(*) FILTER (WHERE audit.event_type = 'OPERATIONS_APPROVED')::bigint AS operations_approved_count,
		count(*) FILTER (WHERE audit.event_type = 'REJECTED')::bigint AS rejected_count,
		count(*) FILTER (WHERE audit.event_type = 'EXPIRED')::bigint AS expired_count,
		count(*) FILTER (WHERE audit.event_type = 'EXECUTED')::bigint AS executed_count,
		jsonb_agg(to_jsonb(audit) ORDER BY audit.created_at,audit.id) AS audit_evidence
	FROM chain.chain_discovery_recovery_audit_v2 AS audit
	GROUP BY audit.request_id
), candidate AS (
	SELECT request.id AS request_id,request.generation,request.status,
		COALESCE(decision.decision_count,0)::bigint AS decision_count,
		COALESCE(audit.audit_count,0)::bigint AS audit_count,
		execution.id AS execution_id,decision.decision_evidence,audit.audit_evidence,
		CASE
			WHEN request.status = 'REJECTED'
			 AND decision.generation = request.generation
			 AND decision.decision_count BETWEEN 1 AND 2
			 AND decision.reject_count = 1
			 AND decision.invalid_decision_count = 0
			 AND execution.id IS NULL
			 AND audit.requested_count = 1 AND audit.rejected_count = 1
			 AND audit.security_approved_count = CASE WHEN decision.security_count = 1 AND
				(SELECT item.decision FROM chain.chain_discovery_recovery_decisions_v2 item
				 WHERE item.request_id = request.id AND item.generation = request.generation
				 AND item.duty = 'SECURITY_REVIEWER') = 'APPROVE' THEN 1 ELSE 0 END
			 AND audit.operations_approved_count = CASE WHEN decision.operations_count = 1 AND
				(SELECT item.decision FROM chain.chain_discovery_recovery_decisions_v2 item
				 WHERE item.request_id = request.id AND item.generation = request.generation
				 AND item.duty = 'OPERATIONS_APPROVER') = 'APPROVE' THEN 1 ELSE 0 END
			 AND audit.expired_count = 0 AND audit.executed_count = 0
			 AND audit.audit_count = 2 + audit.security_approved_count + audit.operations_approved_count
			THEN 'TERMINAL_REJECTED'
			WHEN request.status = 'EXPIRED'
			 AND COALESCE(decision.invalid_decision_count,0) = 0
			 AND COALESCE(decision.reject_count,0) = 0
			 AND (decision.generation IS NULL OR decision.generation = request.generation)
			 AND execution.id IS NULL
			 AND audit.requested_count = 1 AND audit.expired_count = 1
			 AND audit.rejected_count = 0 AND audit.executed_count = 0
			 AND audit.security_approved_count + audit.operations_approved_count = COALESCE(decision.approve_count,0)
			 AND audit.audit_count = 2 + COALESCE(decision.approve_count,0)
			THEN 'TERMINAL_EXPIRED'
			WHEN request.status = 'EXECUTED'
			 AND request.executed_at = execution.created_at
			 AND execution.request_id = request.id AND execution.generation = request.generation
			 AND execution.request_fingerprint_sha256 = public.digest(convert_to(
				concat_ws(':',request.id,request.generation),'UTF8') || execution.evidence_sha256,'sha256')
			 AND decision.generation = request.generation
			 AND decision.decision_count = 2 AND decision.approve_count = 2
			 AND decision.reject_count = 0 AND decision.security_count = 1
			 AND decision.operations_count = 1 AND decision.invalid_decision_count = 0
			 AND request.requester_user_id NOT IN (decision.security_user,decision.operations_user,execution.executor_user_id)
			 AND decision.security_user <> decision.operations_user
			 AND decision.security_user <> execution.executor_user_id
			 AND decision.operations_user <> execution.executor_user_id
			 AND request.requester_login_role::text NOT IN (decision.security_role,decision.operations_role,execution.executor_login_role::text)
			 AND decision.security_role <> decision.operations_role
			 AND decision.security_role <> execution.executor_login_role::text
			 AND decision.operations_role <> execution.executor_login_role::text
			 AND audit.audit_count = 4 AND audit.requested_count = 1
			 AND audit.security_approved_count = 1 AND audit.operations_approved_count = 1
			 AND audit.rejected_count = 0 AND audit.expired_count = 0 AND audit.executed_count = 1
			 AND promotion.id = request.blocked_promotion_id
			 AND promotion.aggregation_id = request.blocked_aggregation_id
			 AND promotion.status = 'ABANDONED'
			 AND promotion.recovery_request_id IS NULL
			 AND promotion.recovery_v2_request_id = request.id
			 AND blocked.id = request.blocked_aggregation_id AND blocked.status = 'INVALIDATED'
			 AND replay.id = request.replay_aggregation_id AND replay.status = 'COMMITTED'
			 AND replay.id <> blocked.id AND replay.chain_asset_id = blocked.chain_asset_id
			 AND replay.scan_from_block <= blocked.scan_from_block
			 AND replay.scan_through_block >= blocked.scan_through_block
			 AND replay.committed_at > promotion.lease_expires_at
			 AND observation_a.id = replay.source_a_observation_id
			 AND observation_b.id = replay.source_b_observation_id
			 AND observation_a.created_at > promotion.lease_expires_at
			 AND observation_b.created_at > promotion.lease_expires_at
			 AND observation_a.provider_group_id <> observation_b.provider_group_id
			 AND activation.id = request.activation_attestation_id
			 AND activation_request.status = 'ATTESTED'
			 AND activation.provider_group_a_id = observation_a.provider_group_id
			 AND activation.provider_manifest_a_id = observation_a.provider_manifest_id
			 AND activation.provider_group_b_id = observation_b.provider_group_id
			 AND activation.provider_manifest_b_id = observation_b.provider_manifest_id
			 AND NOT EXISTS (SELECT 1 FROM chain.chain_production_activation_revocations_v1 item
				WHERE item.attestation_id = activation.id)
			 AND containment.id = request.containment_assessment_id
			 AND containment.status = 'CONTAINED'
			 AND containment.scope_from_block <= blocked.scan_from_block
			 AND containment.scope_through_block >= blocked.scan_through_block
			 AND NOT EXISTS (SELECT 1 FROM chain.chain_activation_impacted_invoices_v1 item
				WHERE item.assessment_id = containment.id
				AND item.containment_action = 'ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED')
			 AND request.blocked_anchor_sha256 = public.digest(
				promotion.blocked_evidence_sha256 || blocked.result_sha256 ||
				int8send(promotion.lease_generation) || timestamptz_send(promotion.lease_expires_at) ||
				uuid_send(containment.attestation_id) || containment.request_fingerprint_sha256 ||
				containment.approval_fingerprint_sha256 || int8send(containment.transaction_count) ||
				int8send(containment.ambiguous_candidate_count) || int8send(containment.invoice_count),'sha256')
			 AND request.replay_anchor_sha256 = public.digest(
				replay.result_sha256 || observation_a.payload_sha256 || observation_b.payload_sha256 ||
				int8send(replay.lease_generation),'sha256')
			 AND request.request_fingerprint_sha256 = public.digest(convert_to(concat_ws(':',
				request.blocked_promotion_id,request.replay_aggregation_id,
				request.activation_attestation_id,request.containment_assessment_id,
				request.reason,extract(epoch FROM (request.expires_at-request.created_at))::bigint,
				request.generation),'UTF8') || request.blocked_anchor_sha256 ||
				request.replay_anchor_sha256 || request.evidence_sha256,'sha256')
			 AND NOT EXISTS (SELECT 1 FROM chain.chain_discovery_aggregations_v3 conflict
				WHERE conflict.chain_asset_id = replay.chain_asset_id AND conflict.status = 'CONFLICT'
				AND conflict.created_at >= request.created_at
				AND int8range(conflict.scan_from_block,conflict.scan_through_block,'[]') &&
					int8range(replay.scan_from_block,replay.scan_through_block,'[]'))
			THEN 'TERMINAL_EXECUTED_V2'
			ELSE '<MISMATCH>'
		END AS authority_state
	FROM chain.chain_discovery_recovery_requests_v2 AS request
	LEFT JOIN decision_rollup AS decision
	  ON decision.request_id = request.id AND decision.generation = request.generation
	LEFT JOIN audit_rollup AS audit ON audit.request_id = request.id
	LEFT JOIN chain.chain_discovery_recovery_executions_v2 AS execution
	  ON execution.request_id = request.id
	LEFT JOIN chain.chain_discovery_promotions_v1 AS promotion
	  ON promotion.id = request.blocked_promotion_id
	LEFT JOIN chain.chain_discovery_aggregations_v3 AS blocked
	  ON blocked.id = request.blocked_aggregation_id
	LEFT JOIN chain.chain_discovery_aggregations_v3 AS replay
	  ON replay.id = request.replay_aggregation_id
	LEFT JOIN chain.chain_discovery_observations_v3 AS observation_a
	  ON observation_a.id = replay.source_a_observation_id
	LEFT JOIN chain.chain_discovery_observations_v3 AS observation_b
	  ON observation_b.id = replay.source_b_observation_id
	LEFT JOIN chain.chain_production_activation_attestations_v1 AS activation
	  ON activation.id = request.activation_attestation_id
	LEFT JOIN chain.chain_activation_requests_v1 AS activation_request
	  ON activation_request.id = activation.request_id
	LEFT JOIN chain.chain_activation_impact_assessments_v1 AS containment
	  ON containment.id = request.containment_assessment_id
)
SELECT request_id::text,generation::text,status::text,decision_count::text,
	audit_count::text,COALESCE(execution_id::text,'<EMPTY>'),authority_state,
	encode(public.digest(convert_to(jsonb_build_object(
		'contract','w2cpay-schema55-recovery-v2-authority-audit-v1',
		'request',(SELECT to_jsonb(source) FROM chain.chain_discovery_recovery_requests_v2 source WHERE source.id = candidate.request_id),
		'decisions',COALESCE(decision_evidence,'[]'::jsonb),
		'execution',(SELECT to_jsonb(source) FROM chain.chain_discovery_recovery_executions_v2 source WHERE source.id = candidate.execution_id),
		'audit',COALESCE(audit_evidence,'[]'::jsonb),'authority_state',authority_state
	)::text,'UTF8'),'sha256'),'hex') AS authority_sha256
FROM candidate
ORDER BY request_id`
}

func schema56PostgresAdminPlaneAuditRecoveryV2Authority(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneRecoveryV2AuthorityAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
	}
	rows, err := transaction.loadRecoveryV2AuthorityRows(ctx, capability, schema56PostgresAdminPlaneRecoveryV2AuthorityAuditSQL())
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
	}
	return schema56PostgresAdminPlaneClassifyRecoveryV2AuthorityRows(rows)
}

func schema56PostgresAdminPlaneClassifyRecoveryV2AuthorityRows(rows [][]string) ([sha256.Size]byte, error) {
	previous := ""
	for _, row := range rows {
		key, err := schema56PostgresAdminPlaneValidateRecoveryV2AuthorityRow(row)
		if err != nil || previous != "" && previous >= key {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
		}
		previous = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneRecoveryV2AuthorityAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneRecoveryV2AuthorityAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidateRecoveryV2AuthorityRow(row []string) (string, error) {
	if len(row) != schema56PostgresAdminPlaneRecoveryV2AuthorityAuditRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneRestoreManifestGenerationDigestPattern.MatchString(row[7]) ||
		row[7] == "0000000000000000000000000000000000000000000000000000000000000000" {
		return "", errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
	}
	values := make([]uint64, 3)
	for index, column := range []int{1, 3, 4} {
		value, err := strconv.ParseUint(row[column], 10, 63)
		if err != nil || strconv.FormatUint(value, 10) != row[column] || column == 1 && value < 1 {
			return "", errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
		}
		values[index] = value
	}
	executionEmpty := row[5] == "<EMPTY>"
	if !executionEmpty && !schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[5]) {
		return "", errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
	}
	valid := false
	switch row[6] {
	case "TERMINAL_REJECTED":
		valid = row[2] == "REJECTED" && executionEmpty && values[1] >= 1 && values[1] <= 2 && values[2] >= 2
	case "TERMINAL_EXPIRED":
		valid = row[2] == "EXPIRED" && executionEmpty && values[1] <= 2 && values[2] >= 2
	case "TERMINAL_EXECUTED_V2":
		valid = row[2] == "EXECUTED" && !executionEmpty && values[1] == 2 && values[2] == 4
	}
	if !valid {
		return "", errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
	}
	return row[0], nil
}
