package migration

import (
	"crypto/sha256"
	"errors"
	"testing"
)

func TestSchema56PostgresAdminPlaneTargetCatalogRowsSHA256IsDomainBoundAndCanonical(t *testing.T) {
	row := []string{"role", "", "w2cpay_fa_intent_owner", "false", "false", "false", "false", "false", "false,false,-1", "search_path=pg_catalog"}
	digest, err := schema56PostgresAdminPlaneTargetCatalogRowsSHA256([][]string{row})
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("digest = %x, %v", digest, err)
	}
	want := schema56CanonicalRowsSHA256([][]string{
		{schema56PostgresAdminPlaneTargetCatalogAuditDomain, schema56PostgresAdminPlaneTargetCatalogAuditVersion},
		row,
	})
	if digest != want {
		t.Fatalf("digest = %x, want %x", digest, want)
	}
	second, err := schema56PostgresAdminPlaneTargetCatalogRowsSHA256([][]string{row})
	if err != nil || second != digest {
		t.Fatalf("repeat digest = %x/%v, want %x", second, err, digest)
	}
}

func TestSchema56PostgresAdminPlaneTargetCatalogRowsSHA256RefusesMalformedOrDuplicateRows(t *testing.T) {
	valid := []string{"schema", "target", "target", "owner", "", "", "", "", "", ""}
	for name, rows := range map[string][][]string{
		"empty":          nil,
		"short":          {{"schema", "target"}},
		"empty-category": {{"", "target", "target", "owner", "", "", "", "", "", ""}},
		"empty-identity": {{"schema", "target", "", "owner", "", "", "", "", "", ""}},
		"duplicate":      {valid, valid},
	} {
		t.Run(name, func(t *testing.T) {
			digest, err := schema56PostgresAdminPlaneTargetCatalogRowsSHA256(rows)
			if !errors.Is(err, errSchema56PostgresAdminPlaneTargetCatalogAudit) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("digest = %x, err = %v", digest, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneTargetCatalogManifestIsExact(t *testing.T) {
	if len(schema56PostgresAdminPlaneTargetRoles) != 9 || len(schema56PostgresAdminPlaneTargetSchemas) != 6 {
		t.Fatalf("roles/schemas = %d/%d", len(schema56PostgresAdminPlaneTargetRoles), len(schema56PostgresAdminPlaneTargetSchemas))
	}
	seen := make(map[string]struct{}, 15)
	for _, identity := range append(append([]string{}, schema56PostgresAdminPlaneTargetRoles...), schema56PostgresAdminPlaneTargetSchemas...) {
		if identity == "" {
			t.Fatal("empty manifest identity")
		}
		if _, exists := seen[identity]; exists {
			t.Fatalf("duplicate manifest identity %q", identity)
		}
		seen[identity] = struct{}{}
	}
}

func TestSchema56PostgresAdminPlaneTargetAuthorizationRowsAreDomainBoundSubset(t *testing.T) {
	role := []string{"role", "", "w2cpay_fa_intent_owner", "false", "true", "false", "false", "false", "false,false,-1", ""}
	relation := []string{"relation", "target", "ledger", "w2cpay_fa_intent_owner", "r", "p", "true,true,f", "heap", "", ""}
	column := []string{"column", "target", "ledger.id", "1", "bigint", "true", "", "", "", ""}
	rows := [][]string{column, role, relation}
	authorization, err := schema56PostgresAdminPlaneTargetAuthorizationRows(rows)
	if err != nil || len(authorization) != 2 {
		t.Fatalf("authorization rows = %#v/%v", authorization, err)
	}
	digest, err := schema56PostgresAdminPlaneTargetAuthorizationRowsSHA256(rows)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("authorization digest = %x/%v", digest, err)
	}
	want, err := schema56PostgresAdminPlaneTargetRowsSHA256(
		[][]string{role, relation},
		schema56PostgresAdminPlaneTargetAuthorizationAuditDomain,
		schema56PostgresAdminPlaneTargetAuthorizationAuditVersion,
	)
	if err != nil || digest != want {
		t.Fatalf("authorization digest = %x, want %x/%v", digest, want, err)
	}
	catalog, err := schema56PostgresAdminPlaneTargetCatalogRowsSHA256(authorization)
	if err != nil || catalog == digest {
		t.Fatalf("catalog/authorization domain collision = %x/%x/%v", catalog, digest, err)
	}
}

func TestSchema56PostgresAdminPlaneTargetAuthorizationRowsRefuseMalformedInput(t *testing.T) {
	for name, rows := range map[string][][]string{
		"empty":            nil,
		"short":            {{"role", ""}},
		"no authorization": {{"column", "target", "ledger.id", "1", "bigint", "true", "", "", "", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := schema56PostgresAdminPlaneTargetAuthorizationRows(rows)
			if !errors.Is(err, errSchema56PostgresAdminPlaneTargetCatalogAudit) || result != nil {
				t.Fatalf("rows/error = %#v/%v", result, err)
			}
		})
	}
}
