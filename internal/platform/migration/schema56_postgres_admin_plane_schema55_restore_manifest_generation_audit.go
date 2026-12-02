package migration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
)

const (
	schema56PostgresAdminPlaneRestoreManifestGenerationAuditVersion  = "schema55-restore-manifest-generation-audit-v1"
	schema56PostgresAdminPlaneRestoreManifestGenerationAuditDomain   = "w2cpay/schema56/admin-plane/schema55/restore-manifest-generation-audit/v1"
	schema56PostgresAdminPlaneRestoreManifestGenerationAuditRawWidth = 14
)

var errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit = errors.New(
	"schema56 PostgreSQL admin-plane restore manifest generation audit refused",
)

var schema56PostgresAdminPlaneRestoreManifestGenerationDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type schema56PostgresAdminPlaneRestoreManifestGenerationAuditTransaction interface {
	loadRestoreManifestGenerationRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

type schema56PostgresAdminPlaneRestoreManifestGenerationEvidence struct {
	generation                uint64
	restoreManifestRootSHA256 [sha256.Size]byte
	auditSHA256               [sha256.Size]byte
}

// The query admits exactly one current LIVE generation backed by a production
// restore that was marked at clean Schema54 and independently verified and
// approved. Historical manifests remain evidence but cannot satisfy this row.
// Every completeness check is evaluated in the caller's already-drained C1
// transaction; there is no current-time, latest-row, count-only or caller-
// selected manifest shortcut.
func schema56PostgresAdminPlaneRestoreManifestGenerationAuditSQL() string {
	return `
WITH current_marker AS (
	SELECT result_version::bigint AS version,result_dirty AS dirty
	FROM infra.current_schema_version_v1()
),
eligible_domain AS (
	SELECT count(*)::bigint AS domain_count,
		min(ordinal)::bigint AS minimum_ordinal,
		max(ordinal)::bigint AS maximum_ordinal,
		count(*) FILTER (WHERE included_from_schema_version <= 54)::bigint AS schema54_domain_count
	FROM infra.restore_manifest_v2_domains
),
candidate AS (
	SELECT
		marker.version,
		marker.dirty,
		disposition.disposition,
		disposition.generation,
		run.id AS run_id,
		run.restore_run_id,
		run.purpose,
		run.schema_version,
		root.domain_count,
		pg_catalog.encode(root.root_sha256,'hex') AS root_sha256,
		verification.id AS verification_id,
		approval.id AS approval_id,
		approval.resulting_generation,
		CASE WHEN
			marker.version = 55 AND NOT marker.dirty
			AND disposition.disposition = 'LIVE'
			AND run.id = run.restore_run_id
			AND run.purpose = 'PRODUCTION_RESTORE'
			AND run.schema_version = 54
			AND run.resulting_generation + 1 = approval.resulting_generation
			AND approval.resulting_generation = disposition.generation
			AND root.domain_count = 34
			AND verification.root_sha256 = root.root_sha256
			AND infra.compute_restore_manifest_v2_root_v1(run.id) = root.root_sha256
			AND eligible_domain.domain_count = 34
			AND eligible_domain.minimum_ordinal = 1
			AND eligible_domain.maximum_ordinal = 34
			AND eligible_domain.schema54_domain_count = 34
			AND (SELECT count(*) FROM infra.restore_manifest_v2_domain_snapshots snapshot
				WHERE snapshot.run_id = run.id) = 34
			AND (SELECT count(*) FROM infra.restore_manifest_v2_staged_domains staged
				JOIN infra.restore_manifest_v2_domain_snapshots snapshot
				  ON snapshot.run_id = staged.run_id
				 AND snapshot.domain_ordinal = staged.domain_ordinal
				WHERE staged.run_id = run.id
				  AND staged.staged_row_count = snapshot.row_count) = 34
			AND (SELECT count(*) FROM infra.restore_manifest_v2_chunks chunk
				WHERE chunk.run_id = run.id) =
				(SELECT COALESCE(sum(snapshot.expected_chunk_count),0)
				 FROM infra.restore_manifest_v2_domain_snapshots snapshot
				 WHERE snapshot.run_id = run.id)
			AND (SELECT COALESCE(sum(chunk.row_count),0) FROM infra.restore_manifest_v2_chunks chunk
				WHERE chunk.run_id = run.id) =
				(SELECT COALESCE(sum(snapshot.row_count),0)
				 FROM infra.restore_manifest_v2_domain_snapshots snapshot
				 WHERE snapshot.run_id = run.id)
			AND run.marker_user_id <> verification.verifier_user_id
			AND run.marker_user_id <> approval.approver_user_id
			AND verification.verifier_user_id <> approval.approver_user_id
			AND run.marker_login_role <> verification.verifier_login_role
			AND run.marker_login_role <> approval.approver_login_role
			AND verification.verifier_login_role <> approval.approver_login_role
		THEN 'EXACT'
		ELSE '<MISMATCH>'
		END AS facts_state
	FROM current_marker AS marker
	JOIN infra.runtime_disposition_v1 AS disposition ON disposition.singleton
	JOIN infra.restore_manifest_v2_runs AS run ON true
	JOIN infra.restore_manifest_v2_roots AS root ON root.run_id = run.id
	JOIN infra.restore_manifest_v2_verifications AS verification
	  ON verification.run_id = run.id AND verification.root_id = root.id
	JOIN infra.restore_manifest_v2_approvals AS approval
	  ON approval.run_id = run.id AND approval.verification_id = verification.id
	CROSS JOIN eligible_domain
	WHERE approval.resulting_generation = disposition.generation
)
SELECT
	version::text,
	dirty::text,
	disposition::text,
	generation::text,
	run_id::text,
	restore_run_id::text,
	purpose::text,
	schema_version::text,
	domain_count::text,
	root_sha256,
	verification_id::text,
	approval_id::text,
	resulting_generation::text,
	facts_state
FROM candidate
ORDER BY generation,run_id,verification_id,approval_id`
}

func schema56PostgresAdminPlaneAuditRestoreManifestGeneration(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneRestoreManifestGenerationAuditTransaction,
) ([sha256.Size]byte, error) {
	evidence, err := schema56PostgresAdminPlaneAuditRestoreManifestGenerationEvidence(
		ctx,
		capability,
		transaction,
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit
	}
	return evidence.auditSHA256, nil
}

func schema56PostgresAdminPlaneAuditRestoreManifestGenerationEvidence(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneRestoreManifestGenerationAuditTransaction,
) (schema56PostgresAdminPlaneRestoreManifestGenerationEvidence, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return schema56PostgresAdminPlaneRestoreManifestGenerationEvidence{}, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit
	}
	rows, err := transaction.loadRestoreManifestGenerationRows(
		ctx, capability, schema56PostgresAdminPlaneRestoreManifestGenerationAuditSQL(),
	)
	if err != nil {
		return schema56PostgresAdminPlaneRestoreManifestGenerationEvidence{}, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit
	}
	return schema56PostgresAdminPlaneClassifyRestoreManifestGenerationEvidence(rows)
}

func schema56PostgresAdminPlaneClassifyRestoreManifestGenerationRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	evidence, err := schema56PostgresAdminPlaneClassifyRestoreManifestGenerationEvidence(rows)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit
	}
	return evidence.auditSHA256, nil
}

func schema56PostgresAdminPlaneClassifyRestoreManifestGenerationEvidence(
	rows [][]string,
) (schema56PostgresAdminPlaneRestoreManifestGenerationEvidence, error) {
	if len(rows) != 1 || len(rows[0]) != schema56PostgresAdminPlaneRestoreManifestGenerationAuditRawWidth {
		return schema56PostgresAdminPlaneRestoreManifestGenerationEvidence{}, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit
	}
	row := rows[0]
	if row[0] != "55" || row[1] != "false" || row[2] != "LIVE" ||
		row[4] != row[5] || row[6] != "PRODUCTION_RESTORE" ||
		row[7] != "54" || row[8] != "34" || row[13] != "EXACT" ||
		!schema56PostgresAdminPlaneRestoreManifestGenerationDigestPattern.MatchString(row[9]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[4]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[10]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[11]) {
		return schema56PostgresAdminPlaneRestoreManifestGenerationEvidence{}, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit
	}
	generation, err := strconv.ParseUint(row[3], 10, 63)
	if err != nil || generation < 3 || strconv.FormatUint(generation, 10) != row[3] || row[12] != row[3] {
		return schema56PostgresAdminPlaneRestoreManifestGenerationEvidence{}, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit
	}
	rootBytes, err := hex.DecodeString(row[9])
	if err != nil || len(rootBytes) != sha256.Size {
		return schema56PostgresAdminPlaneRestoreManifestGenerationEvidence{}, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit
	}
	var root [sha256.Size]byte
	copy(root[:], rootBytes)
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneRestoreManifestGenerationAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneRestoreManifestGenerationAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneRestoreManifestGenerationEvidence{
		generation:                generation,
		restoreManifestRootSHA256: root,
		auditSHA256:               schema56PostgresAdminPlaneCrashHashSum(hash),
	}, nil
}
