package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
)

const (
	schema56PostgresAdminPlaneActivationRevocationImpactAuditVersion  = "schema55-activation-revocation-impact-audit-v1"
	schema56PostgresAdminPlaneActivationRevocationImpactAuditDomain   = "w2cpay/schema56/admin-plane/schema55/activation-revocation-impact-audit/v1"
	schema56PostgresAdminPlaneActivationRevocationImpactAuditRawWidth = 10
)

var errSchema56PostgresAdminPlaneActivationRevocationImpactAudit = errors.New(
	"schema56 PostgreSQL admin-plane activation/revocation impact audit refused",
)

type schema56PostgresAdminPlaneActivationRevocationImpactAuditTransaction interface {
	loadActivationRevocationImpactRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The query fingerprints every activation request, including rejected and
// expired terminal requests. An ATTESTED request is admitted only when its two
// approvals and attestation are exactly attributed. A revoked attestation is
// admitted only when its complete current provenance and invoice impact sets
// are covered exactly once by independently approved CONTAINED assessments.
// No clock, latest-row selector or positive-only inner join can hide unfinished
// authority or containment evidence.
func schema56PostgresAdminPlaneActivationRevocationImpactAuditSQL() string {
	return `
WITH approval_rollup AS (
	SELECT approval.request_id,
		count(*)::bigint AS approval_count,
		count(*) FILTER (WHERE approval.decision = 'APPROVE')::bigint AS approve_count,
		count(*) FILTER (WHERE approval.decision = 'REJECT')::bigint AS reject_count,
		count(*) FILTER (WHERE approval.duty = 'SECURITY_REVIEWER')::bigint AS security_count,
		count(*) FILTER (WHERE approval.duty = 'OPERATIONS_APPROVER')::bigint AS operations_count,
		(array_agg(approval.id ORDER BY approval.id) FILTER (WHERE approval.duty = 'SECURITY_REVIEWER'))[1] AS security_id,
		(array_agg(approval.id ORDER BY approval.id) FILTER (WHERE approval.duty = 'OPERATIONS_APPROVER'))[1] AS operations_id,
		(array_agg(approval.approver_user_id ORDER BY approval.id) FILTER (WHERE approval.duty = 'SECURITY_REVIEWER'))[1] AS security_user,
		(array_agg(approval.approver_user_id ORDER BY approval.id) FILTER (WHERE approval.duty = 'OPERATIONS_APPROVER'))[1] AS operations_user,
		min(approval.approver_login_role::text) FILTER (WHERE approval.duty = 'SECURITY_REVIEWER') AS security_role,
		min(approval.approver_login_role::text) FILTER (WHERE approval.duty = 'OPERATIONS_APPROVER') AS operations_role,
		(array_agg(approval.evidence_sha256 ORDER BY approval.id) FILTER (WHERE approval.duty = 'SECURITY_REVIEWER'))[1] AS security_evidence,
		(array_agg(approval.evidence_sha256 ORDER BY approval.id) FILTER (WHERE approval.duty = 'OPERATIONS_APPROVER'))[1] AS operations_evidence,
		jsonb_agg(to_jsonb(approval) ORDER BY approval.duty,approval.id) AS approval_evidence
	FROM chain.chain_activation_approvals_v1 AS approval
	GROUP BY approval.request_id
), expected_transaction AS (
	SELECT attestation.id AS attestation_id,provenance.blockchain_transaction_id,
		provenance.aggregation_id,provenance.source_a_observation_id,
		provenance.source_b_observation_id,transaction_state.block_number,
		btrim(transaction_state.txid) AS txid,transaction_state.event_index,
		provenance.canonical_evidence_sha256,'EXACT'::text AS impact_basis,true AS actionable
	FROM chain.chain_production_activation_attestations_v1 AS attestation
	JOIN chain.chain_discovery_transaction_provenance_v1 AS provenance
	  ON provenance.activation_attribution = 'EXACT'
	 AND provenance.activation_attestation_id = attestation.id
	JOIN chain.blockchain_transactions AS transaction_state
	  ON transaction_state.id = provenance.blockchain_transaction_id
	UNION ALL
	SELECT candidate.activation_attestation_id,provenance.blockchain_transaction_id,
		provenance.aggregation_id,provenance.source_a_observation_id,
		provenance.source_b_observation_id,transaction_state.block_number,
		btrim(transaction_state.txid),transaction_state.event_index,
		provenance.canonical_evidence_sha256,'AMBIGUOUS_CANDIDATE'::text,false
	FROM chain.chain_activation_provenance_candidates_v1 AS candidate
	JOIN chain.chain_discovery_transaction_provenance_v1 AS provenance
	  ON provenance.blockchain_transaction_id = candidate.provenance_transaction_id
	 AND provenance.activation_attribution = 'AMBIGUOUS'
	JOIN chain.blockchain_transactions AS transaction_state
	  ON transaction_state.id = provenance.blockchain_transaction_id
), expected_invoice AS (
	SELECT DISTINCT expected.attestation_id,allocation.invoice_id,
		expected.blockchain_transaction_id
	FROM expected_transaction AS expected
	JOIN payments.payment_allocations AS allocation
	  ON allocation.blockchain_transaction_id = expected.blockchain_transaction_id
	 AND allocation.status IN ('PROVISIONAL','CONFIRMED')
	WHERE expected.impact_basis = 'EXACT'
), actual_transaction AS (
	SELECT assessment.revocation_id,impact.*
	FROM chain.chain_activation_impact_assessments_v1 AS assessment
	JOIN chain.chain_activation_impacted_transactions_v1 AS impact
	  ON impact.assessment_id = assessment.id
), actual_invoice AS (
	SELECT assessment.revocation_id,impact.*
	FROM chain.chain_activation_impact_assessments_v1 AS assessment
	JOIN chain.chain_activation_impacted_invoices_v1 AS impact
	  ON impact.assessment_id = assessment.id
), assessment_rollup AS (
	SELECT assessment.revocation_id,
		count(*)::bigint AS assessment_count,
		count(*) FILTER (WHERE assessment.status = 'CONTAINED')::bigint AS contained_count,
		count(*) FILTER (WHERE assessment.status <> 'CONTAINED')::bigint AS unfinished_count,
		COALESCE(sum(assessment.transaction_count),0)::bigint AS exact_transaction_count,
		COALESCE(sum(assessment.ambiguous_candidate_count),0)::bigint AS ambiguous_transaction_count,
		COALESCE(sum(assessment.invoice_count),0)::bigint AS invoice_count,
		count(*) FILTER (WHERE
			assessment.approver_user_id IS NULL
			OR assessment.approver_login_role IS NULL
			OR assessment.approved_at IS NULL
			OR assessment.approved_at < assessment.created_at
			OR assessment.assessor_user_id = assessment.approver_user_id
			OR assessment.assessor_login_role = assessment.approver_login_role
			OR assessment.transaction_count <> (SELECT count(*) FROM chain.chain_activation_impacted_transactions_v1 item WHERE item.assessment_id = assessment.id AND item.actionable)
			OR assessment.ambiguous_candidate_count <> (SELECT count(*) FROM chain.chain_activation_impacted_transactions_v1 item WHERE item.assessment_id = assessment.id AND NOT item.actionable)
			OR assessment.invoice_count <> (SELECT count(DISTINCT item.invoice_id) FROM chain.chain_activation_impacted_invoices_v1 item WHERE item.assessment_id = assessment.id)
		)::bigint AS invalid_assessment_count,
		jsonb_agg(to_jsonb(assessment) ORDER BY assessment.id) AS assessment_evidence
	FROM chain.chain_activation_impact_assessments_v1 AS assessment
	GROUP BY assessment.revocation_id
), candidate AS (
	SELECT request.id AS request_id,request.status,attestation.id AS attestation_id,
		revocation.id AS revocation_id,
		COALESCE(assessment.assessment_count,0)::bigint AS assessment_count,
		COALESCE(assessment.exact_transaction_count,0)::bigint AS exact_transaction_count,
		COALESCE(assessment.ambiguous_transaction_count,0)::bigint AS ambiguous_transaction_count,
		COALESCE(assessment.invoice_count,0)::bigint AS invoice_count,
		approval.approval_count,approval.approve_count,approval.reject_count,
		approval.security_count,approval.operations_count,approval.security_id,
		approval.operations_id,approval.security_user,approval.operations_user,
		approval.security_role,approval.operations_role,approval.security_evidence,
		approval.operations_evidence,approval.approval_evidence,
		assessment.contained_count,assessment.unfinished_count,
		assessment.invalid_assessment_count,assessment.assessment_evidence,
		CASE
			WHEN request.status = 'EXPIRED'
			 AND COALESCE(approval.approval_count,0) = 0
			 AND attestation.id IS NULL AND revocation.id IS NULL
			THEN 'TERMINAL_EXPIRED'
			WHEN request.status = 'REJECTED'
			 AND COALESCE(approval.approval_count,0) BETWEEN 1 AND 2
			 AND approval.reject_count = 1
			 AND attestation.id IS NULL AND revocation.id IS NULL
			THEN 'TERMINAL_REJECTED'
			WHEN request.status = 'ATTESTED'
			 AND approval.approval_count = 2 AND approval.approve_count = 2
			 AND approval.reject_count = 0 AND approval.security_count = 1
			 AND approval.operations_count = 1
			 AND approval.security_id = attestation.security_approval_id
			 AND approval.operations_id = attestation.operations_approval_id
			 AND approval.security_user <> approval.operations_user
			 AND approval.security_role <> approval.operations_role
			 AND approval.security_evidence <> approval.operations_evidence
			 AND request.requester_user_id NOT IN (approval.security_user,approval.operations_user)
			 AND request.requester_login_role::text NOT IN (approval.security_role,approval.operations_role)
			 AND attestation.request_id = request.id
			 AND ROW(attestation.provider_group_a_id,attestation.provider_manifest_a_id,
				attestation.provider_group_b_id,attestation.provider_manifest_b_id,
				attestation.infrastructure_evidence_sha256,attestation.test_report_sha256,
				attestation.valid_until)
				IS NOT DISTINCT FROM ROW(request.provider_group_a_id,request.provider_manifest_a_id,
				request.provider_group_b_id,request.provider_manifest_b_id,
				request.infrastructure_evidence_sha256,request.test_report_sha256,
				request.valid_until)
			 AND attestation.valid_from BETWEEN request.valid_from AND request.valid_until
			 AND attestation.independence_claim_sha256 = request.request_fingerprint_sha256
			 AND revocation.id IS NULL AND COALESCE(assessment.assessment_count,0) = 0
			THEN 'TERMINAL_ACTIVE'
			WHEN request.status = 'ATTESTED'
			 AND approval.approval_count = 2 AND approval.approve_count = 2
			 AND approval.reject_count = 0 AND approval.security_count = 1
			 AND approval.operations_count = 1
			 AND approval.security_id = attestation.security_approval_id
			 AND approval.operations_id = attestation.operations_approval_id
			 AND approval.security_user <> approval.operations_user
			 AND approval.security_role <> approval.operations_role
			 AND approval.security_evidence <> approval.operations_evidence
			 AND request.requester_user_id NOT IN (approval.security_user,approval.operations_user)
			 AND request.requester_login_role::text NOT IN (approval.security_role,approval.operations_role)
			 AND attestation.request_id = request.id
			 AND ROW(attestation.provider_group_a_id,attestation.provider_manifest_a_id,
				attestation.provider_group_b_id,attestation.provider_manifest_b_id,
				attestation.infrastructure_evidence_sha256,attestation.test_report_sha256,
				attestation.valid_until)
				IS NOT DISTINCT FROM ROW(request.provider_group_a_id,request.provider_manifest_a_id,
				request.provider_group_b_id,request.provider_manifest_b_id,
				request.infrastructure_evidence_sha256,request.test_report_sha256,
				request.valid_until)
			 AND attestation.valid_from BETWEEN request.valid_from AND request.valid_until
			 AND attestation.independence_claim_sha256 = request.request_fingerprint_sha256
			 AND revocation.attestation_id = attestation.id
			 AND revocation.revoked_at >= attestation.created_at
			 AND revocation.revoker_user_id NOT IN (request.requester_user_id,approval.security_user,approval.operations_user)
			 AND revocation.revoker_login_role::text NOT IN (request.requester_login_role::text,approval.security_role,approval.operations_role)
			 AND revocation.request_fingerprint_sha256 = public.digest(convert_to(attestation.id::text || ':' || revocation.reason,'UTF8') || revocation.evidence_sha256,'sha256')
			 AND assessment.assessment_count > 0
			 AND assessment.contained_count = assessment.assessment_count
			 AND assessment.unfinished_count = 0
			 AND assessment.invalid_assessment_count = 0
			 AND NOT EXISTS (
				SELECT 1 FROM chain.chain_activation_impact_assessments_v1 item
				WHERE item.revocation_id = revocation.id AND (
					item.attestation_id <> attestation.id
					OR item.assessor_user_id IN (request.requester_user_id,approval.security_user,approval.operations_user,revocation.revoker_user_id)
					OR item.assessor_login_role::text IN (request.requester_login_role::text,approval.security_role,approval.operations_role,revocation.revoker_login_role::text)
					OR item.approver_user_id IN (request.requester_user_id,approval.security_user,approval.operations_user,revocation.revoker_user_id)
					OR item.approver_login_role::text IN (request.requester_login_role::text,approval.security_role,approval.operations_role,revocation.revoker_login_role::text)
				)
			 )
			 AND (SELECT count(*) FROM actual_transaction item WHERE item.revocation_id = revocation.id) =
				 (SELECT count(DISTINCT expected.blockchain_transaction_id) FROM expected_transaction expected WHERE expected.attestation_id = attestation.id)
			 AND (SELECT count(*) FROM actual_transaction item WHERE item.revocation_id = revocation.id) =
				 (SELECT count(DISTINCT item.blockchain_transaction_id) FROM actual_transaction item WHERE item.revocation_id = revocation.id)
			 AND NOT EXISTS (
				SELECT 1 FROM expected_transaction expected
				WHERE expected.attestation_id = attestation.id AND NOT EXISTS (
					SELECT 1 FROM actual_transaction actual
					WHERE actual.revocation_id = revocation.id
					  AND ROW(actual.blockchain_transaction_id,actual.aggregation_id,
						actual.source_a_observation_id,actual.source_b_observation_id,
						actual.block_number,btrim(actual.txid),actual.event_index,
						actual.canonical_evidence_sha256,actual.impact_basis,actual.actionable)
						IS NOT DISTINCT FROM ROW(expected.blockchain_transaction_id,expected.aggregation_id,
						expected.source_a_observation_id,expected.source_b_observation_id,
						expected.block_number,expected.txid,expected.event_index,
						expected.canonical_evidence_sha256,expected.impact_basis,expected.actionable)
				)
			 )
			 AND NOT EXISTS (
				SELECT 1 FROM actual_transaction actual
				WHERE actual.revocation_id = revocation.id AND NOT EXISTS (
					SELECT 1 FROM expected_transaction expected
					WHERE expected.attestation_id = attestation.id
					  AND ROW(actual.blockchain_transaction_id,actual.aggregation_id,
						actual.source_a_observation_id,actual.source_b_observation_id,
						actual.block_number,btrim(actual.txid),actual.event_index,
						actual.canonical_evidence_sha256,actual.impact_basis,actual.actionable)
						IS NOT DISTINCT FROM ROW(expected.blockchain_transaction_id,expected.aggregation_id,
						expected.source_a_observation_id,expected.source_b_observation_id,
						expected.block_number,expected.txid,expected.event_index,
						expected.canonical_evidence_sha256,expected.impact_basis,expected.actionable)
				)
			 )
			 AND (SELECT count(*) FROM actual_invoice item WHERE item.revocation_id = revocation.id) =
				 (SELECT count(*) FROM expected_invoice expected WHERE expected.attestation_id = attestation.id)
			 AND (SELECT count(*) FROM actual_invoice item WHERE item.revocation_id = revocation.id) =
				 (SELECT count(DISTINCT (item.invoice_id,item.blockchain_transaction_id)) FROM actual_invoice item WHERE item.revocation_id = revocation.id)
			 AND NOT EXISTS (
				SELECT 1 FROM expected_invoice expected
				WHERE expected.attestation_id = attestation.id AND NOT EXISTS (
					SELECT 1 FROM actual_invoice actual WHERE actual.revocation_id = revocation.id
					AND actual.invoice_id = expected.invoice_id
					AND actual.blockchain_transaction_id = expected.blockchain_transaction_id
				)
			 )
			 AND NOT EXISTS (
				SELECT 1 FROM actual_invoice actual
				WHERE actual.revocation_id = revocation.id AND (
					NOT EXISTS (SELECT 1 FROM expected_invoice expected
						WHERE expected.attestation_id = attestation.id
						AND expected.invoice_id = actual.invoice_id
						AND expected.blockchain_transaction_id = actual.blockchain_transaction_id)
					OR actual.containment_action IN ('DELIVERED_UNACKNOWLEDGED_RISK','ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED')
				)
			 )
			THEN 'TERMINAL_REVOKED_CONTAINED'
			ELSE '<MISMATCH>'
		END AS authority_state
	FROM chain.chain_activation_requests_v1 AS request
	LEFT JOIN approval_rollup AS approval ON approval.request_id = request.id
	LEFT JOIN chain.chain_production_activation_attestations_v1 AS attestation
	  ON attestation.request_id = request.id
	LEFT JOIN chain.chain_production_activation_revocations_v1 AS revocation
	  ON revocation.attestation_id = attestation.id
	LEFT JOIN assessment_rollup AS assessment ON assessment.revocation_id = revocation.id
)
SELECT request_id::text,status::text,COALESCE(attestation_id::text,'<EMPTY>'),
	COALESCE(revocation_id::text,'<EMPTY>'),assessment_count::text,
	exact_transaction_count::text,ambiguous_transaction_count::text,invoice_count::text,
	authority_state,
	encode(public.digest(convert_to(jsonb_build_object(
		'contract','w2cpay-schema55-activation-revocation-impact-audit-v1',
		'request_id',request_id,'request_status',status,'attestation_id',attestation_id,
		'revocation_id',revocation_id,'approvals',COALESCE(approval_evidence,'[]'::jsonb),
		'assessments',COALESCE(assessment_evidence,'[]'::jsonb),
		'request',(SELECT to_jsonb(source) FROM chain.chain_activation_requests_v1 source WHERE source.id = candidate.request_id),
		'attestation',(SELECT to_jsonb(source) FROM chain.chain_production_activation_attestations_v1 source WHERE source.id = candidate.attestation_id),
		'revocation',(SELECT to_jsonb(source) FROM chain.chain_production_activation_revocations_v1 source WHERE source.id = candidate.revocation_id),
		'authority_state',authority_state,
		'impacted_transactions',COALESCE((SELECT jsonb_agg(to_jsonb(item)
			ORDER BY item.assessment_id,item.blockchain_transaction_id)
			FROM actual_transaction item WHERE item.revocation_id = candidate.revocation_id),'[]'::jsonb),
		'impacted_invoices',COALESCE((SELECT jsonb_agg(to_jsonb(item)
			ORDER BY item.assessment_id,item.invoice_id,item.blockchain_transaction_id)
			FROM actual_invoice item WHERE item.revocation_id = candidate.revocation_id),'[]'::jsonb)
	)::text,'UTF8'),'sha256'),'hex') AS authority_sha256
FROM candidate
ORDER BY request_id`
}

func schema56PostgresAdminPlaneAuditActivationRevocationImpact(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneActivationRevocationImpactAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
	}
	rows, err := transaction.loadActivationRevocationImpactRows(
		ctx, capability, schema56PostgresAdminPlaneActivationRevocationImpactAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
	}
	return schema56PostgresAdminPlaneClassifyActivationRevocationImpactRows(rows)
}

func schema56PostgresAdminPlaneClassifyActivationRevocationImpactRows(rows [][]string) ([sha256.Size]byte, error) {
	previous := ""
	for _, row := range rows {
		key, err := schema56PostgresAdminPlaneValidateActivationRevocationImpactRow(row)
		if err != nil || previous != "" && previous >= key {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
		}
		previous = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneActivationRevocationImpactAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneActivationRevocationImpactAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidateActivationRevocationImpactRow(row []string) (string, error) {
	if len(row) != schema56PostgresAdminPlaneActivationRevocationImpactAuditRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneRestoreManifestGenerationDigestPattern.MatchString(row[9]) ||
		row[9] == "0000000000000000000000000000000000000000000000000000000000000000" {
		return "", errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
	}
	counts := make([]uint64, 4)
	for index := range counts {
		value, err := strconv.ParseUint(row[index+4], 10, 63)
		if err != nil || strconv.FormatUint(value, 10) != row[index+4] {
			return "", errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
		}
		counts[index] = value
	}
	attestationEmpty := row[2] == "<EMPTY>"
	revocationEmpty := row[3] == "<EMPTY>"
	if !attestationEmpty && !schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[2]) ||
		!revocationEmpty && !schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[3]) {
		return "", errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
	}
	valid := false
	switch row[8] {
	case "TERMINAL_EXPIRED":
		valid = row[1] == "EXPIRED" && attestationEmpty && revocationEmpty && counts[0] == 0 && counts[1] == 0 && counts[2] == 0 && counts[3] == 0
	case "TERMINAL_REJECTED":
		valid = row[1] == "REJECTED" && attestationEmpty && revocationEmpty && counts[0] == 0 && counts[1] == 0 && counts[2] == 0 && counts[3] == 0
	case "TERMINAL_ACTIVE":
		valid = row[1] == "ATTESTED" && !attestationEmpty && revocationEmpty && counts[0] == 0 && counts[1] == 0 && counts[2] == 0 && counts[3] == 0
	case "TERMINAL_REVOKED_CONTAINED":
		valid = row[1] == "ATTESTED" && !attestationEmpty && !revocationEmpty && counts[0] > 0
	}
	if !valid {
		return "", errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
	}
	return row[0], nil
}
