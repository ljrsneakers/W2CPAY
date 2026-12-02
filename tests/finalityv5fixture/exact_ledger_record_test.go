package finalityv5fixture

import (
	"bytes"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

func TestBuildExactLedgerPrepareRecord(t *testing.T) {
	fixture, err := BuildExactLedgerPrepareRecord(
		time.Date(2026, 8, 26, 3, 4, 5, 0, time.UTC),
		"principal.delivery.fixture",
		"idempotency.delivery.fixture",
		"namespace.delivery.fixture",
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := fixture.Record.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsedRaw, err := parsed.CanonicalCopyV2()
	if err != nil || !bytes.Equal(parsedRaw, raw) {
		t.Fatal("canonical Record did not round trip exactly")
	}
	if len(fixture.CanonicalRequestRaw) == 0 || len(fixture.BeforeStateRaw) == 0 ||
		len(fixture.AfterStateRaw) == 0 || fixture.BeforeStateSHA256 == "" ||
		fixture.AfterStateSHA256 == "" || fixture.PrincipalBinding == "" {
		t.Fatal("fixture omitted protected carrier fields")
	}
}
