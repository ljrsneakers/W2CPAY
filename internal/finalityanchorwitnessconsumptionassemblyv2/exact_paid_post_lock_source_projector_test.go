package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidPostLockSourceProjectorConsumesCompleteA25V1(t *testing.T) {
	path := filepath.Join("exact_paid_post_lock_source_projector.go")
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"func projectExactPaidPostLockSourceV1(input exactPaidCompleteLockedFactsPGV1)",
		"sameExactPaidLockedFactsForPostLockV1(input.locked, input.reread.raw)",
		"input.reread.legacyMatchEvidence",
		"input.reread.legacyConflict",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("production A23 lost complete-A25 anchor %q", required)
		}
	}
	for _, forbidden := range []string{"context.", "QueryRow", " FOR UPDATE", "clock_timestamp", "INSERT INTO", "UPDATE ", ".Commit("} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("production A23 contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidProjectionFixedDecimal18V1(t *testing.T) {
	value := pgtype.Numeric{Int: big.NewInt(123), Exp: -2, Valid: true}
	got, err := exactPaidProjectionFixedDecimal18V1(value)
	if err != nil || got != "1.230000000000000000" {
		t.Fatalf("fixed decimal mismatch: got=%q err=%v", got, err)
	}
	if _, err := exactPaidProjectionFixedDecimal18V1(pgtype.Numeric{Int: big.NewInt(1), Exp: -19, Valid: true}); !errors.Is(err, errExactPaidPostLockSourceProjectorV1) {
		t.Fatalf("sub-18-decimal residue accepted: %v", err)
	}
}

func TestExactPaidPostLockSourceProjectorRejectsIncompleteValueV1(t *testing.T) {
	if _, err := projectExactPaidPostLockSourceV1(exactPaidCompleteLockedFactsPGV1{}); !errors.Is(err, errExactPaidPostLockSourceProjectorV1) {
		t.Fatalf("incomplete A25 input accepted: %v", err)
	}
}
