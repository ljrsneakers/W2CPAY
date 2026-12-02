package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	schema56PostgresAdminPlaneSchema55RestoreActivationAuditVersion = "schema55-restore-activation-audit-v1"
	schema56PostgresAdminPlaneSchema55RestoreActivationAuditDomain  = "w2cpay/schema56/admin-plane/schema55/restore-activation-audit/v1"
)

var errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit = errors.New(
	"schema56 PostgreSQL admin-plane Schema55 restore/activation audit refused",
)

// The adapter must implement every read against the same already-drained C1
// transaction. The external lease lifetime additionally proves that the
// deployment root and current physical primary remain pinned until the last
// local fact has been classified.
type schema56PostgresAdminPlaneSchema55RestoreActivationAuditTransaction interface {
	schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditTransaction
	schema56PostgresAdminPlaneRestoreManifestGenerationAuditTransaction
	schema56PostgresAdminPlaneSchema55BusinessFingerprintTransaction
	schema56PostgresAdminPlaneActivationRevocationImpactAuditTransaction
	schema56PostgresAdminPlaneRecoveryV2AuthorityAuditTransaction
}

// These are the frozen eight fields of the final Schema55 audit domain. The
// cluster field is the external-current-primary binding digest, rather than a
// database name or OID promoted into deployment authority.
type schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence struct {
	deploymentIdentitySHA256 [sha256.Size]byte
	clusterIdentitySHA256    [sha256.Size]byte
	restoreManifestSHA256    [sha256.Size]byte
	activationGeneration     uint64
	revocationSHA256         [sha256.Size]byte
	recoverySHA256           [sha256.Size]byte
	businessFingerprint      [sha256.Size]byte
	authorityFingerprint     [sha256.Size]byte
	factsSHA256              [sha256.Size]byte
}

func schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	transaction schema56PostgresAdminPlaneSchema55RestoreActivationAuditTransaction,
) (schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) ||
		!lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}

	clusterIdentity, err := schema56PostgresAdminPlaneAuditExternalCurrentPrimaryBinding(
		ctx, capability, selector, lease, transaction,
	)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}
	restoreManifest, err := schema56PostgresAdminPlaneAuditRestoreManifestGenerationEvidence(
		ctx, capability, transaction,
	)
	if err != nil || restoreManifest.generation != selector.generation {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}
	businessComponents, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprintComponents(
		ctx, capability, transaction,
	)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}
	businessFingerprint, err := schema56PostgresAdminPlaneComposeSchema55BusinessFingerprint(businessComponents)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}
	revocation, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}
	recovery, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}
	authorityFingerprint, err := schema56PostgresAdminPlaneComposeSchema55AuthorityFingerprint(
		businessComponents.v3Authority,
		revocation,
		recovery,
	)
	if err != nil || !lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}

	evidence := schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{
		deploymentIdentitySHA256: selector.deploymentRootSHA256,
		clusterIdentitySHA256:    clusterIdentity,
		restoreManifestSHA256:    restoreManifest.auditSHA256,
		activationGeneration:     restoreManifest.generation,
		revocationSHA256:         revocation,
		recoverySHA256:           recovery,
		businessFingerprint:      businessFingerprint,
		authorityFingerprint:     authorityFingerprint,
	}
	evidence.factsSHA256 = schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidenceSHA256(evidence)
	if schema56PostgresAdminPlaneValidateSchema55RestoreActivationAuditEvidence(evidence) != nil {
		return schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{},
			errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}
	return evidence, nil
}

func schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidenceSHA256(
	evidence schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneSchema55RestoreActivationAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneSchema55RestoreActivationAuditVersion)
	mapping := schema56PostgresAdminPlaneSchema55RestoreActivationMappingSHA256()
	_, _ = hash.Write(mapping[:])
	_, _ = hash.Write(evidence.deploymentIdentitySHA256[:])
	_, _ = hash.Write(evidence.clusterIdentitySHA256[:])
	_, _ = hash.Write(evidence.restoreManifestSHA256[:])
	var generation [8]byte
	binary.BigEndian.PutUint64(generation[:], evidence.activationGeneration)
	_, _ = hash.Write(generation[:])
	_, _ = hash.Write(evidence.revocationSHA256[:])
	_, _ = hash.Write(evidence.recoverySHA256[:])
	_, _ = hash.Write(evidence.businessFingerprint[:])
	_, _ = hash.Write(evidence.authorityFingerprint[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneValidateSchema55RestoreActivationAuditEvidence(
	evidence schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence,
) error {
	if evidence.deploymentIdentitySHA256 == ([sha256.Size]byte{}) ||
		evidence.clusterIdentitySHA256 == ([sha256.Size]byte{}) ||
		evidence.restoreManifestSHA256 == ([sha256.Size]byte{}) ||
		evidence.activationGeneration < 3 ||
		evidence.revocationSHA256 == ([sha256.Size]byte{}) ||
		evidence.recoverySHA256 == ([sha256.Size]byte{}) ||
		evidence.businessFingerprint == ([sha256.Size]byte{}) ||
		evidence.authorityFingerprint == ([sha256.Size]byte{}) ||
		evidence.factsSHA256 == ([sha256.Size]byte{}) ||
		evidence.factsSHA256 != schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidenceSHA256(evidence) {
		return errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit
	}
	return nil
}
