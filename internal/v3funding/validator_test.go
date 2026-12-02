package v3funding

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"
)

func atom(t *testing.T, s string) Atomic {
	t.Helper()
	a, e := ParseAtomic(s)
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func valid(t *testing.T) Snapshot {
	n := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	s := Snapshot{Now: n, InvoiceID: "i", IntentInvoiceID: "i", ReservationInvoiceID: "i", WalletID: "w", InvoiceWalletID: "w", ComplianceWalletID: "w", AssetID: "a", InvoiceAssetID: "a", ReservationAssetID: "a", TransactionAssetID: "a", TransactionID: "t", ProvenanceTransactionID: "t", FinalityTransactionID: "t", AggregationID: "g", ProvenanceAggregationID: "g", PromotionAggregationID: "g", ActivationID: "x", ProvenanceActivationID: "x", PromotionActivationID: "x", Network: "TRON", ChainID: "mainnet", AssetCode: "USDT", TokenStandard: "TRC20", Contract: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", CanonicalContract: "41a614f803b6fd780986a42c78ec9c7f77e6ded13c", Decimals: 6, AssetActive: true, WalletActive: true, WalletOwnershipValid: true, TransactionSuccess: true, TransactionConfirmed: true, TransactionFinalized: true, DiscoveryContractVersion: 3, CanonicalDigest: "d", ProvenanceDigest: "d", PromotionStatus: "PROMOTED", ActivationAttribution: "EXACT", ActivationRequestStatus: "ATTESTED", ActivationValidFrom: n.Add(-time.Hour), ActivationValidUntil: n.Add(time.Hour), ManifestAID: "ma", ManifestBID: "mb", ManifestAValidUntil: n.Add(time.Hour), ManifestBValidUntil: n.Add(time.Hour), IndependentObservations: true, ObservationResultEqual: true, CurrentPolicy: true, DecisionPolicy: true, FinalityStatus: "SATISFIED", FinalityDistinctGroups: 2, FinalityRequiredGroups: 2, FinalityFingerprintsEqual: true, CurrentProviderConfigs: true, ContradictionAbsent: true, ComplianceClear: true, ComplianceCheckedAt: n.Add(-time.Minute), ComplianceValidUntil: n.Add(time.Hour), ComplianceCurrentCount: 1, IntentCurrent: true, ReservationActive: true, ReservationTupleValid: true, BlockTimestamp: n, InvoiceCreatedAt: n.Add(-time.Hour), InvoiceExpiresAt: n.Add(time.Hour), Allocated: atom(t, "40"), PriorAllocated: atom(t, "60"), Expected: atom(t, "100"), Sequence: 2, EligibilityClass: "IN_WINDOW", InvoiceStatus: "PENDING"}
	s.WalletAddressCanonical = "41aa"
	s.TransactionDestinationCanonical = "41aa"
	s.AggregationStatus = "COMMITTED"
	s.ObservationPayloadDigestA = hex.EncodeToString(bytes32("payload-a"))
	s.ObservationPayloadDigestB = hex.EncodeToString(bytes32("payload-b"))
	s.AggregationResultDigest = aggregateDigest(s.ObservationPayloadDigestA, s.ObservationPayloadDigestB)
	s.ObservationManifestDigestA = "manifest-digest"
	s.ObservationManifestDigestB = "manifest-digest"
	s.ObservationEventDigestA = "event-digest"
	s.ObservationEventDigestB = "event-digest"
	s.ObservationProviderGroupA = "ga"
	s.ObservationProviderGroupB = "gb"
	s.ActivationProviderGroupA = "ga"
	s.ActivationProviderGroupB = "gb"
	s.ObservationManifestA = "ma"
	s.ObservationManifestB = "mb"
	s.OperatorIdentityA = "oa"
	s.OperatorIdentityB = "ob"
	s.TrustRootA = "ra"
	s.TrustRootB = "rb"
	s.InfrastructureControlA = "ia"
	s.InfrastructureControlB = "ib"
	return s
}

func bytes32(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}
func TestValidateOutcomesAndBoundaries(t *testing.T) {
	s := valid(t)
	r, e := ValidateInWindowReference(s)
	if e != nil || r.Outcome != "EXACT" || r.NewTotal.String() != "100" {
		t.Fatalf("%+v %v", r, e)
	}
	s.Allocated = atom(t, "41")
	r, e = ValidateInWindowReference(s)
	if e != nil || r.Outcome != "OVERPAID" {
		t.Fatal(r, e)
	}
	s = valid(t)
	s.BlockTimestamp = s.InvoiceCreatedAt
	if _, e = ValidateInWindowReference(s); e != nil {
		t.Fatal(e)
	}
	s.BlockTimestamp = s.InvoiceExpiresAt
	if _, e = ValidateInWindowReference(s); e != nil {
		t.Fatal(e)
	}
	s.BlockTimestamp = s.InvoiceExpiresAt.Add(time.Nanosecond)
	if !errors.Is(func() error { _, e := ValidateInWindowReference(s); return e }(), ErrIneligible) {
		t.Fatal("upper boundary accepted")
	}
}

func TestEverySecurityDimensionFailsClosed(t *testing.T) {
	base := valid(t)
	cases := map[string]func(*Snapshot){
		"invoice": func(s *Snapshot) { s.IntentInvoiceID = "z" }, "wallet": func(s *Snapshot) { s.ComplianceWalletID = "z" }, "asset": func(s *Snapshot) { s.Contract = "bad" }, "transaction": func(s *Snapshot) { s.ProvenanceTransactionID = "z" }, "provenance": func(s *Snapshot) { s.ProvenanceDigest = "z" }, "aggregation": func(s *Snapshot) { s.PromotionAggregationID = "z" }, "aggregation_digest": func(s *Snapshot) { s.ObservationPayloadDigestA = hex.EncodeToString(bytes32("tamper")) }, "promotion": func(s *Snapshot) { s.PromotionStatus = "LEASED" }, "activation": func(s *Snapshot) { s.ActivationRevoked = true }, "manifest": func(s *Snapshot) { s.ManifestARevoked = true }, "manifest_binding": func(s *Snapshot) { s.ObservationManifestA = "wrong" }, "manifest_digest": func(s *Snapshot) { s.ObservationManifestDigestB = "wrong" }, "event_digest": func(s *Snapshot) { s.ObservationEventDigestB = "wrong" }, "group_binding": func(s *Snapshot) { s.ActivationProviderGroupB = "wrong" }, "finality": func(s *Snapshot) { s.FinalityDistinctGroups = 1 }, "config": func(s *Snapshot) { s.CurrentProviderConfigs = false }, "contradiction": func(s *Snapshot) { s.ContradictionAbsent = false }, "compliance": func(s *Snapshot) { s.ComplianceCurrentCount = 2 }, "intent": func(s *Snapshot) { s.IntentCurrent = false }, "reservation": func(s *Snapshot) { s.ReservationActive = false }, "time": func(s *Snapshot) { s.Now = s.ActivationValidUntil }, "amount": func(s *Snapshot) { s.Allocated = Atomic{} }, "late": func(s *Snapshot) { s.EligibilityClass = "LATE" }, "post_paid": func(s *Snapshot) { s.EligibilityClass = "POST_PAID" }, "post_cancelled": func(s *Snapshot) { s.EligibilityClass = "POST_CANCELLED" }, "unknown_eligibility": func(s *Snapshot) { s.EligibilityClass = "BOGUS" }}
	for n, mut := range cases {
		t.Run(n, func(t *testing.T) {
			s := base
			mut(&s)
			if _, e := ValidateInWindowReference(s); !errors.Is(e, ErrIneligible) {
				t.Fatalf("accepted: %v", e)
			}
		})
	}
}

func TestDigestGoldenAndFieldTamper(t *testing.T) {
	f := DigestFields{"55000000-0000-7000-8000-000000000001", "55000000-0000-7000-8000-000000000002", "55000000-0000-7000-8000-000000000003", "55000000-0000-7000-8000-000000000004", "55000000-0000-7000-8000-000000000005", "55000000-0000-7000-8000-000000000006", "55000000-0000-7000-8000-000000000007", "55000000-0000-7000-8000-000000000008", "55000000-0000-7000-8000-000000000009", "55000000-0000-7000-8000-00000000000a", "55000000-0000-7000-8000-00000000000b", "55000000-0000-7000-8000-00000000000c", "100", "60", "40", "2", "IN_WINDOW", "2026-08-02T12:00:00Z"}
	got, e := Digest(f)
	if e != nil {
		t.Fatal(e)
	}
	const want = "b89dbdf66037c12ab569e8779c9836bd403d43473696986604083b4764fb2857"
	if got != want {
		t.Fatalf("golden=%s", got)
	}
	v := reflect.ValueOf(&f).Elem()
	for i := 0; i < v.NumField(); i++ {
		x := f
		reflect.ValueOf(&x).Elem().Field(i).SetString(v.Field(i).String() + "x")
		d, e := Digest(x)
		if e == nil && d == got {
			t.Fatalf("field %d tamper not detected", i)
		}
	}
}

func TestAtomicCanonicalAndNoFloat(t *testing.T) {
	for _, s := range []string{"", "01", "-1", "1.0"} {
		if _, e := ParseAtomic(s); e == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	typ := reflect.TypeOf(Snapshot{})
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).Type.Kind() == reflect.Float32 || typ.Field(i).Type.Kind() == reflect.Float64 {
			t.Fatalf("float field %s", typ.Field(i).Name)
		}
	}
}
