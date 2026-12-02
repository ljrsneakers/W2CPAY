package rates

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPairAndScopeMakePricingDirectionAndIdentityExplicit(
	t *testing.T,
) {
	pair, err := NewPair("USDT", "USD")
	if err != nil ||
		!pair.Valid() ||
		pair.PaymentUnit() != "USDT" ||
		pair.PricingUnit() != "USD" ||
		pair.String() != "USDT/USD" {
		t.Fatalf("pair = %#v, %v", pair, err)
	}
	identity, err := NewPair("USDT", "USDT")
	if err != nil || identity.String() != "USDT/USDT" {
		t.Fatalf("identity pair = %#v, %v", identity, err)
	}

	scope, err := NewPairScope("tron:usdt/usd", 7, pair)
	if err != nil ||
		!scope.Valid() ||
		scope.Key() != "tron:usdt/usd" ||
		scope.ConfigVersion() != 7 ||
		scope.Pair() != pair {
		t.Fatalf("scope = %#v, %v", scope, err)
	}
	nextVersion, err := NewPairScope("tron:usdt/usd", 8, pair)
	if err != nil || nextVersion == scope {
		t.Fatalf("versioned scope = %#v, %v", nextVersion, err)
	}

	for _, codes := range [][2]string{
		{"", "USD"},
		{"U", "USD"},
		{"usdt", "USD"},
		{"USDT", "US-D"},
		{"USDT", strings.Repeat("A", maxCodeLength+1)},
	} {
		if candidate, candidateErr := NewPair(
			codes[0],
			codes[1],
		); candidateErr == nil ||
			!errors.Is(candidateErr, ErrInvalidPair) ||
			candidate.Valid() {
			t.Errorf(
				"NewPair(%q, %q) = %#v, %v",
				codes[0],
				codes[1],
				candidate,
				candidateErr,
			)
		}
	}
	for _, input := range []struct {
		key     string
		version int64
		pair    Pair
	}{
		{key: "", version: 1, pair: pair},
		{key: " leading", version: 1, pair: pair},
		{key: "trailing ", version: 1, pair: pair},
		{key: "bad key", version: 1, pair: pair},
		{key: "valid", version: 0, pair: pair},
		{key: "valid", version: 1, pair: Pair{}},
	} {
		if candidate, candidateErr := NewPairScope(
			input.key,
			input.version,
			input.pair,
		); candidateErr == nil ||
			!errors.Is(candidateErr, ErrInvalidPair) ||
			candidate.Valid() {
			t.Errorf("NewPairScope(%#v) = %#v, %v", input, candidate, candidateErr)
		}
	}
	if (Pair{}).Valid() ||
		(Pair{}).String() != "" ||
		(PairScope{}).Valid() {
		t.Fatal("zero pair or scope is valid")
	}
}

func TestObservationSeparatesNaturalKeyFromContentFingerprint(
	t *testing.T,
) {
	pair, err := NewPair("USDT", "USD")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := NewPairScope("tron:usdt/usd", 3, pair)
	if err != nil {
		t.Fatal(err)
	}
	rate, err := ParsePositiveDecimal("01.0000")
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := NewEvidence(
		[]byte(`{"provider_product":"USDT-USD","sequence":"42"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	observedAt := time.Date(
		2026,
		time.July,
		30,
		10,
		0,
		0,
		123,
		time.UTC,
	)
	validUntil := observedAt.Add(time.Minute)
	first := newObservation(
		"COINBASE_PRIMARY",
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		scope,
		"trade-42",
		rate,
		observedAt,
		validUntil,
		evidence,
	)
	backup := newObservation(
		"COINBASE_BACKUP",
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		scope,
		"trade-42",
		rate,
		observedAt.In(time.FixedZone("test", 8*60*60)),
		validUntil.In(time.FixedZone("test", 8*60*60)),
		evidence,
	)
	if !first.Valid() || !backup.Valid() {
		t.Fatal("valid observations were rejected")
	}
	if first.BackendID() == backup.BackendID() ||
		first.SourceName() != "COINBASE" ||
		first.TrustDomain() != "coinbase.com" ||
		first.SourceKind() != SourceMarket ||
		first.Scope() != scope ||
		first.ExternalEventID() != "trade-42" ||
		first.Rate() != rate ||
		!first.ObservedAt().Equal(observedAt.Round(time.Microsecond)) ||
		!first.SourceValidUntil().Equal(validUntil.Round(time.Microsecond)) ||
		first.Key() != backup.Key() ||
		first.ContentFingerprint() != backup.ContentFingerprint() ||
		first.Key().Hex() == "" ||
		first.ContentFingerprint().Hex() == "" {
		t.Fatal("observation metadata or identity is unstable")
	}
	relation, compareErr := CompareObservations(first, backup)
	if compareErr != nil || relation != ObservationDuplicate {
		t.Fatalf("backup relation = %q, %v", relation, compareErr)
	}

	changedRate, err := ParsePositiveDecimal("1.01")
	if err != nil {
		t.Fatal(err)
	}
	conflicting := newObservation(
		"COINBASE_BACKUP",
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		scope,
		"trade-42",
		changedRate,
		observedAt,
		validUntil,
		evidence,
	)
	relation, compareErr = CompareObservations(first, conflicting)
	if relation != ObservationConflict ||
		!errors.Is(compareErr, ErrObservationConflict) ||
		first.Key() != conflicting.Key() ||
		first.ContentFingerprint() == conflicting.ContentFingerprint() {
		t.Fatalf("conflict relation = %q, %v", relation, compareErr)
	}

	distinct := newObservation(
		"COINBASE_PRIMARY",
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		scope,
		"trade-43",
		rate,
		observedAt,
		validUntil,
		evidence,
	)
	relation, compareErr = CompareObservations(first, distinct)
	if compareErr != nil || relation != ObservationDistinct {
		t.Fatalf("event-distinct relation = %q, %v", relation, compareErr)
	}

	nextScope, err := NewPairScope(scope.Key(), 4, pair)
	if err != nil {
		t.Fatal(err)
	}
	nextConfiguration := newObservation(
		"COINBASE_PRIMARY",
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		nextScope,
		"trade-42",
		rate,
		observedAt,
		validUntil,
		evidence,
	)
	relation, compareErr = CompareObservations(first, nextConfiguration)
	if compareErr != nil || relation != ObservationDistinct {
		t.Fatalf("scope-distinct relation = %q, %v", relation, compareErr)
	}

	returned := first.Evidence().JSON()
	clear(returned)
	if !first.Valid() ||
		bytes.Equal(first.Evidence().JSON(), returned) {
		t.Fatal("observation exposed mutable evidence")
	}
	if relation, err := CompareObservations(
		Observation{},
		first,
	); relation != "" || !errors.Is(err, ErrInvalidObservation) {
		t.Fatalf("invalid relation = %q, %v", relation, err)
	}
	if (Observation{}).Valid() ||
		(ObservationKey{}).Valid() ||
		(ContentFingerprint{}).Valid() {
		t.Fatal("zero observation or identity is valid")
	}
}

func TestObservationIdentityUsesPostgresMicrosecondPrecision(t *testing.T) {
	pair, err := NewPair("USDT", "USD")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := NewPairScope("pair-config", 1, pair)
	if err != nil {
		t.Fatal(err)
	}
	rate, err := ParsePositiveDecimal("1")
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := NewEvidence([]byte(`{"provider":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 7, 30, 10, 0, 0, 123456100, time.UTC)
	first := newObservation(
		"PRIMARY",
		"SOURCE",
		"source.example",
		SourceMarket,
		scope,
		"event-1",
		rate,
		base,
		base.Add(time.Minute),
		evidence,
	)
	sameDatabaseInstant := newObservation(
		"PRIMARY",
		"SOURCE",
		"source.example",
		SourceMarket,
		scope,
		"event-1",
		rate,
		base.Add(200*time.Nanosecond),
		base.Add(time.Minute+200*time.Nanosecond),
		evidence,
	)
	if first.Key() != sameDatabaseInstant.Key() ||
		first.ContentFingerprint() !=
			sameDatabaseInstant.ContentFingerprint() {
		t.Fatal("sub-microsecond spellings produced different identities")
	}
}

func TestExportedProviderAndTrustIdentifierValidation(t *testing.T) {
	for _, valid := range []string{
		"ALPHA",
		"ALPHA_2",
		"MARKET-DATA",
	} {
		if !ValidBackendID(valid) || !ValidSourceName(valid) {
			t.Errorf("safe identifier %q rejected", valid)
		}
	}
	for _, invalid := range []string{
		"",
		"alpha",
		"_ALPHA",
		"-ALPHA",
		"ALPHA SPACE",
		strings.Repeat("A", maxBackendID+1),
	} {
		if ValidBackendID(invalid) {
			t.Errorf("backend ID %q accepted", invalid)
		}
	}
	for _, valid := range []string{
		"coinbase.com",
		"api-1.coinbase.com",
		"internal",
	} {
		if !ValidTrustDomain(valid) {
			t.Errorf("trust domain %q rejected", valid)
		}
	}
	for _, invalid := range []string{
		"",
		"Coinbase.com",
		".coinbase.com",
		"coinbase.com.",
		"coinbase..com",
		"-coinbase.com",
		"coinbase-.com",
		"coinbase_com",
		strings.Repeat("a", maxTrustDomain+1),
	} {
		if ValidTrustDomain(invalid) {
			t.Errorf("trust domain %q accepted", invalid)
		}
	}
}
