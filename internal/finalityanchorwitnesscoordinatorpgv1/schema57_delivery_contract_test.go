package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57DeliveryKeepsRuntimeBehindThreeFixedEntriesV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_delivery_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"exact_paid_delivery_jobs",
		"_v28_exact_paid_delivery_candidates_v1",
		"claim_v28_exact_paid_delivery_v1",
		"renew_v28_exact_paid_delivery_v1",
		"finish_v28_exact_paid_delivery_v1",
		"FOR UPDATE SKIP LOCKED",
		"lease_generation=job.lease_generation+1",
		"job.lease_expires_at > protected_now",
		"TO w2cpay_fa_admission_owner",
		"FROM PUBLIC,",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 delivery lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT ON", "GRANT INSERT ON", "GRANT UPDATE ON",
		"TO w2cpay_fa_admission_login", "pg_sleep", "LOOP",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 delivery acquired forbidden surface %q", forbidden)
		}
	}
}
