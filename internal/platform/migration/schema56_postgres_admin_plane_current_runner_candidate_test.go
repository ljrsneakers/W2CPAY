package migration

import (
	"crypto/sha256"
	"errors"
	"testing"
)

func TestSchema56PostgresAdminPlaneCurrentRunnerBindsExactOpenedDatabaseURLCandidate(
	t *testing.T,
) {
	dsn := "postgres://w2cpay_owner:01234567890123456789012345678901@database.example:5432/w2cpay"
	runner := &Runner{databaseURLSHA256: sha256.Sum256([]byte(dsn))}
	if !schema56PostgresAdminPlaneRunnerDatabaseURLBoundCandidate(runner, dsn) {
		t.Fatal("exact Runner database URL binding was rejected")
	}
	for _, drifted := range []string{
		"postgres://w2cpay_owner:11234567890123456789012345678901@database.example:5432/w2cpay",
		"postgres://w2cpay_owner:01234567890123456789012345678901@other.example:5432/w2cpay",
		"postgres://w2cpay_owner:01234567890123456789012345678901@database.example:5432/other",
	} {
		if schema56PostgresAdminPlaneRunnerDatabaseURLBoundCandidate(runner, drifted) {
			t.Fatalf("drifted Runner database URL was accepted: %q", drifted)
		}
	}
	if schema56PostgresAdminPlaneRunnerDatabaseURLBoundCandidate(&Runner{}, dsn) ||
		schema56PostgresAdminPlaneRunnerDatabaseURLBoundCandidate(runner, "") {
		t.Fatal("empty Runner database URL binding was accepted")
	}
}

func TestSchema56PostgresAdminPlaneCurrentRunnerRemainsUnregisteredCandidate(
	t *testing.T,
) {
	if candidate, err := newSchema56PostgresAdminPlaneCurrentRunnerCandidate(
		nil,
		"postgres://w2cpay_owner:01234567890123456789012345678901@database.example:5432/w2cpay",
	); candidate != nil || !errors.Is(err, errSchema56PostgresAdminPlaneRunnerCandidate) {
		t.Fatalf("nil current Runner candidate = %#v/%v", candidate, err)
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
