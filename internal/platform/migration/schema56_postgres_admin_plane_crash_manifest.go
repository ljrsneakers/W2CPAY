package migration

import (
	"crypto/sha256"
	"encoding/hex"
)

const (
	schema56PostgresAdminPlaneMigrationUpSHA256           = "5e65da330d68f4374e72d3e99fde19c7717861f30df6297f34b78aaef79b1de3"
	schema56PostgresAdminPlaneMigrationDownSHA256         = "b26bd02f000a142dbf643dd37cd5995c50c6fd291aa5269b6504b8f2a730798c"
	schema56PostgresAdminPlaneCrashManifestApprovedSHA256 = "dc4ff21b976ef9efbd2ca0e12834d20ef7c95b915d73e20ff9da44d49427016e"
)

func schema56PostgresAdminPlaneApprovedCrashManifest() (schema56PostgresAdminPlaneCrashManifest, error) {
	source, ok := schema56PostgresAdminPlaneDecodeSHA256(schema56PostgresAdminPlaneMigrationUpSHA256)
	if !ok {
		return schema56PostgresAdminPlaneCrashManifest{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	baseCatalog, ok := schema56PostgresAdminPlaneDecodeSHA256(
		schema56PostgresAdminPlaneSchema55CatalogSHA256,
	)
	if !ok {
		return schema56PostgresAdminPlaneCrashManifest{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	baseBusiness := schema56PostgresAdminPlaneSchema55AuditContractSHA256()
	targetCatalog := schema56PostgresAdminPlaneTargetContractSHA256(
		"w2cpay/schema56/admin-plane/target-catalog-contract/v1",
		source,
		baseCatalog,
	)
	targetBusiness := schema56PostgresAdminPlaneTargetContractSHA256(
		"w2cpay/schema56/admin-plane/target-business-contract/v1",
		source,
		baseBusiness,
	)
	manifest := schema56PostgresAdminPlaneCrashManifest{
		sourceSHA256:                 source,
		baseCatalogContractSHA256:    baseCatalog,
		baseBusinessContractSHA256:   baseBusiness,
		targetCatalogContractSHA256:  targetCatalog,
		targetBusinessContractSHA256: targetBusiness,
	}
	manifest.factsSHA256 = schema56PostgresAdminPlaneCrashManifestSHA256(manifest)
	approved, ok := schema56PostgresAdminPlaneDecodeSHA256(
		schema56PostgresAdminPlaneCrashManifestApprovedSHA256,
	)
	if !ok || manifest.factsSHA256 != approved ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil {
		return schema56PostgresAdminPlaneCrashManifest{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return manifest, nil
}

func schema56PostgresAdminPlaneTargetContractSHA256(
	domain string,
	source [sha256.Size]byte,
	base [sha256.Size]byte,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, domain)
	_, _ = hash.Write(source[:])
	_, _ = hash.Write(base[:])
	bootstrapSource := schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceSHA256()
	_, _ = hash.Write(bootstrapSource[:])
	down, ok := schema56PostgresAdminPlaneDecodeSHA256(schema56PostgresAdminPlaneMigrationDownSHA256)
	if ok {
		_, _ = hash.Write(down[:])
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneDecodeSHA256(value string) ([sha256.Size]byte, bool) {
	var result [sha256.Size]byte
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != sha256.Size {
		return result, false
	}
	copy(result[:], raw)
	return result, true
}
