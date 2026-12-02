package migration

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSchema56PostgresAdminPlaneApprovedCrashManifestMatchesReviewedSources(t *testing.T) {
	t.Parallel()
	for path, expected := range map[string]string{
		filepath.Join("..", "..", "..", "migrations", "000056_finality_authority_foundation.up.sql"):   schema56PostgresAdminPlaneMigrationUpSHA256,
		filepath.Join("..", "..", "..", "migrations", "000056_finality_authority_foundation.down.sql"): schema56PostgresAdminPlaneMigrationDownSHA256,
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if actual := fmt.Sprintf("%x", sha256.Sum256(raw)); actual != expected {
			t.Fatalf("reviewed migration digest %s = %s, want %s", path, actual, expected)
		}
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		approved, _ := schema56PostgresAdminPlaneDecodeSHA256(
			schema56PostgresAdminPlaneCrashManifestApprovedSHA256,
		)
		candidate := schema56PostgresAdminPlaneCrashManifestCandidateForTest(t)
		t.Fatalf("approved manifest refused: %v; candidate=%x approved=%x", err, candidate.factsSHA256, approved)
	}
	second, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil || second != manifest {
		t.Fatalf("second manifest/error = %#v/%v", second, err)
	}
	if manifest.targetCatalogContractSHA256 == manifest.targetBusinessContractSHA256 ||
		manifest.sourceSHA256 == manifest.targetCatalogContractSHA256 ||
		manifest.baseCatalogContractSHA256 == manifest.targetCatalogContractSHA256 ||
		manifest.baseBusinessContractSHA256 == manifest.targetBusinessContractSHA256 {
		t.Fatal("manifest contract domains are not separated")
	}
}

func schema56PostgresAdminPlaneCrashManifestCandidateForTest(t *testing.T) schema56PostgresAdminPlaneCrashManifest {
	t.Helper()
	source, ok := schema56PostgresAdminPlaneDecodeSHA256(schema56PostgresAdminPlaneMigrationUpSHA256)
	if !ok {
		t.Fatal("invalid source digest")
	}
	baseCatalog, ok := schema56PostgresAdminPlaneDecodeSHA256(schema56PostgresAdminPlaneSchema55CatalogSHA256)
	if !ok {
		t.Fatal("invalid base catalog digest")
	}
	baseBusiness := schema56PostgresAdminPlaneSchema55AuditContractSHA256()
	manifest := schema56PostgresAdminPlaneCrashManifest{
		sourceSHA256:                source,
		baseCatalogContractSHA256:   baseCatalog,
		baseBusinessContractSHA256:  baseBusiness,
		targetCatalogContractSHA256: schema56PostgresAdminPlaneTargetContractSHA256("w2cpay/schema56/admin-plane/target-catalog-contract/v1", source, baseCatalog),
		targetBusinessContractSHA256: schema56PostgresAdminPlaneTargetContractSHA256(
			"w2cpay/schema56/admin-plane/target-business-contract/v1", source, baseBusiness,
		),
	}
	manifest.factsSHA256 = schema56PostgresAdminPlaneCrashManifestSHA256(manifest)
	return manifest
}
