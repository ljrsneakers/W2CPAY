package migration

import (
	"context"
	"crypto/sha256"
	"errors"
)

const (
	schema56PostgresAdminPlaneSchema55AuthorityFingerprintVersion = "schema55-authority-fingerprint-v1"
	schema56PostgresAdminPlaneSchema55AuthorityFingerprintDomain  = "w2cpay/schema56/admin-plane/schema55/authority-fingerprint/v1"
)

var errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint = errors.New(
	"schema56 PostgreSQL admin-plane Schema55 authority fingerprint refused",
)

// This candidate binds the three executable authority domains evaluated in
// the same already-drained C1 transaction. It is intentionally independent of
// deployment and cluster identity; those external-root fields remain the final
// restore/activation mapping boundary and are not synthesized here.
type schema56PostgresAdminPlaneSchema55AuthorityFingerprintTransaction interface {
	schema56PostgresAdminPlaneV3AuthorityAuditTransaction
	schema56PostgresAdminPlaneActivationRevocationImpactAuditTransaction
	schema56PostgresAdminPlaneRecoveryV2AuthorityAuditTransaction
}

func schema56PostgresAdminPlaneAuditSchema55AuthorityFingerprint(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneSchema55AuthorityFingerprintTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint
	}

	provenance, err := schema56PostgresAdminPlaneAuditV3Authority(ctx, capability, transaction)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint
	}
	activation, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(ctx, capability, transaction)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint
	}
	recovery, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(ctx, capability, transaction)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint
	}
	return schema56PostgresAdminPlaneComposeSchema55AuthorityFingerprint(
		provenance,
		activation,
		recovery,
	)
}

func schema56PostgresAdminPlaneComposeSchema55AuthorityFingerprint(
	provenance [sha256.Size]byte,
	activation [sha256.Size]byte,
	recovery [sha256.Size]byte,
) ([sha256.Size]byte, error) {
	if provenance == ([sha256.Size]byte{}) || activation == ([sha256.Size]byte{}) ||
		recovery == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneSchema55AuthorityFingerprintDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneSchema55AuthorityFingerprintVersion)
	mapping := schema56PostgresAdminPlaneSchema55RestoreActivationMappingSHA256()
	_, _ = hash.Write(mapping[:])
	schema56PostgresAdminPlaneWriteSchema55AuthorityDomain(hash, "v3-attestation-provenance", provenance)
	schema56PostgresAdminPlaneWriteSchema55AuthorityDomain(hash, "activation-revocation-impact-containment", activation)
	schema56PostgresAdminPlaneWriteSchema55AuthorityDomain(hash, "reviewed-v2-recovery", recovery)
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneWriteSchema55AuthorityDomain(
	hash interface{ Write([]byte) (int, error) },
	domain string,
	digest [sha256.Size]byte,
) {
	schema56PostgresAdminPlaneCrashWriteString(hash, domain)
	_, _ = hash.Write(digest[:])
}
