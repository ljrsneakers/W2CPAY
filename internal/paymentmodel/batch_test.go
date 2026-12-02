package paymentmodel

import (
	"fmt"
	"math/big"
	"math/rand"
	"reflect"
	"testing"
	"testing/quick"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/paidkeyset"
)

func batchAllocation(key string, amount *big.Int) Allocation {
	return Allocation{
		EventKey:            key,
		EvidenceFingerprint: "fp:" + key + ":" + amount.String(),
		Amount:              new(big.Int).Set(amount),
		Status:              Confirmed,
		BlockTime:           time.Unix(1000, 0).UTC(),
	}
}

func applyClosedFacts(in Aggregate, facts []Allocation) (Result, error) {
	return ApplyCompleteSet(in, closedSetProof(), facts)
}

func TestApplyCompleteSetSplitPaymentReducesOnce(t *testing.T) {
	in := base(100)
	result, err := applyClosedFacts(in, []Allocation{
		batchAllocation("tron:tx-b:0", big.NewInt(60)),
		batchAllocation("tron:tx-a:0", big.NewInt(40)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Aggregate.Status != Paid || !result.EmitPaid || !result.Aggregate.PaidFact {
		t.Fatalf("exact batch result = %+v", result)
	}
	if result.Aggregate.Version != in.Version+1 {
		t.Fatalf("version = %d, want %d", result.Aggregate.Version, in.Version+1)
	}
	received, confirmed := Totals(result.Aggregate)
	if received.Cmp(big.NewInt(100)) != 0 || confirmed.Cmp(received) != 0 {
		t.Fatalf("received=%s confirmed=%s", received, confirmed)
	}
}

func TestApplyCompleteSetOverpaidHasNoTransientPaid(t *testing.T) {
	in := base(100)
	result, err := applyClosedFacts(in, []Allocation{
		batchAllocation("tron:tx-a:0", big.NewInt(100)),
		batchAllocation("tron:tx-b:0", big.NewInt(100)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Aggregate.Status != Overpaid || result.Aggregate.PaidFact || result.EmitPaid {
		t.Fatalf("overpaid batch exposed a paid fact: %+v", result)
	}
	if result.Aggregate.Version != in.Version+1 {
		t.Fatalf("version = %d, want one increment", result.Aggregate.Version)
	}
}

func TestApplyCompleteSetContainsExactSetAbovePaidKeyBudget(t *testing.T) {
	facts := make([]Allocation, paidkeyset.MaxAllocationKeys+1)
	for index := range facts {
		facts[index] = batchAllocation(
			fmt.Sprintf("TRON:%064x:%d", index+1, index),
			big.NewInt(1),
		)
	}
	in := base(int64(len(facts)))
	result, err := applyClosedFacts(in, facts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Aggregate.Status != ManualReview || result.Aggregate.PaidFact ||
		result.EmitPaid || !result.PaidGenerationBudgetExceeded ||
		!result.RequireFulfillmentHold {
		t.Fatalf("over-budget exact set escaped containment: %+v", result)
	}
	if len(result.Aggregate.Allocations) != len(facts) ||
		len(result.Aggregate.PaidAllocationKeys) != 0 {
		t.Fatalf("over-budget containment lost money or created paid keys: %+v", result.Aggregate)
	}
	received, confirmed := Totals(result.Aggregate)
	if received.Cmp(in.Expected) != 0 || confirmed.Cmp(received) != 0 {
		t.Fatalf("contained totals received=%s confirmed=%s expected=%s", received, confirmed, in.Expected)
	}

	replay, err := applyClosedFacts(result.Aggregate, facts)
	if err != nil {
		t.Fatal(err)
	}
	if replay.Changed || replay.Aggregate.Version != result.Aggregate.Version ||
		!replay.PaidGenerationBudgetExceeded || replay.EmitPaid {
		t.Fatalf("over-budget replay was not idempotently contained: %+v", replay)
	}
}

func TestApplyCompleteSetAllowsExactSetAtPaidKeyBudget(t *testing.T) {
	facts := make([]Allocation, paidkeyset.MaxAllocationKeys)
	for index := range facts {
		facts[index] = batchAllocation(
			fmt.Sprintf("TRON:%064x:%d", index+1, index),
			big.NewInt(1),
		)
	}
	result, err := applyClosedFacts(base(int64(len(facts))), facts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Aggregate.Status != Paid || !result.Aggregate.PaidFact ||
		!result.EmitPaid || result.PaidGenerationBudgetExceeded {
		t.Fatalf("at-budget exact set did not establish PAID: %+v", result)
	}
}

func TestApplyCompleteSetSurplusCombinationsNeverEmitPaid(t *testing.T) {
	tests := []struct {
		name  string
		facts []Allocation
	}{
		{
			name: "exact transfer plus one",
			facts: []Allocation{
				batchAllocation("tron:exact:0", big.NewInt(100)),
				batchAllocation("tron:surplus:0", big.NewInt(1)),
			},
		},
		{
			name: "split exact total plus one",
			facts: []Allocation{
				batchAllocation("tron:forty:0", big.NewInt(40)),
				batchAllocation("tron:sixty:0", big.NewInt(60)),
				batchAllocation("tron:surplus:0", big.NewInt(1)),
			},
		},
		{
			name: "V1 and V3 each contain one hundred",
			facts: []Allocation{
				batchAllocation("tron:V1:0", big.NewInt(100)),
				batchAllocation("tron:V3:0", big.NewInt(100)),
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			in := base(100)
			result, err := applyClosedFacts(in, test.facts)
			if err != nil {
				t.Fatal(err)
			}
			if result.Aggregate.Status != Overpaid || result.Aggregate.PaidFact || result.EmitPaid {
				t.Fatalf("surplus closed set exposed paid: %+v", result)
			}
			if result.Aggregate.Version != in.Version+1 {
				t.Fatalf("version=%d, want %d", result.Aggregate.Version, in.Version+1)
			}
		})
	}
}

func TestApplyCompleteSetRequiresExplicitDatabaseClosureProof(t *testing.T) {
	fact := batchAllocation("tron:proof:0", big.NewInt(100))
	proofs := []CompleteSetProof{
		{},
		{InvoiceRowLockHeld: true, Unpaginated: true},
		{SerializableTransaction: true, Unpaginated: true},
		{SerializableTransaction: true, InvoiceRowLockHeld: true},
	}
	for _, proof := range proofs {
		in := base(100)
		before := fingerprint(in)
		if _, err := ApplyCompleteSet(in, proof, []Allocation{fact}); err != ErrInvalid {
			t.Fatalf("incomplete proof %+v error = %v", proof, err)
		}
		if fingerprint(in) != before {
			t.Fatalf("incomplete proof %+v mutated input", proof)
		}
	}
}

func TestApplyCompleteSetRejectsDeltaMissingKnownFact(t *testing.T) {
	known := batchAllocation("tron:known:0", big.NewInt(40))
	first, err := applyClosedFacts(base(100), []Allocation{known})
	if err != nil {
		t.Fatal(err)
	}
	before := fingerprint(first.Aggregate)
	if _, err := applyClosedFacts(first.Aggregate, []Allocation{
		batchAllocation("tron:new:0", big.NewInt(60)),
	}); err != ErrInvalid {
		t.Fatalf("delta missing known fact error = %v", err)
	}
	if fingerprint(first.Aggregate) != before {
		t.Fatal("rejected delta mutated input")
	}
}

func TestPaidAllocationKeysetMustReconstructExpectedExactly(t *testing.T) {
	hundred := batchAllocation("tron:hundred:0", big.NewInt(100))
	one := batchAllocation("tron:one:0", big.NewInt(1))
	forty := batchAllocation("tron:forty:0", big.NewInt(40))
	sixty := batchAllocation("tron:sixty:0", big.NewInt(60))
	tests := []Aggregate{
		{
			Expected:  big.NewInt(100),
			ExpiresAt: time.Unix(2000, 0),
			Status:    ManualReview,
			Version:   4,
			Allocations: map[string]Allocation{
				hundred.EventKey: hundred,
				one.EventKey:     one,
			},
			PaidFact: true,
			PaidAllocationKeys: map[string]struct{}{
				hundred.EventKey: {},
				one.EventKey:     {},
			},
		},
		{
			Expected:  big.NewInt(100),
			ExpiresAt: time.Unix(2000, 0),
			Status:    Paid,
			Version:   4,
			Allocations: map[string]Allocation{
				forty.EventKey: forty,
				sixty.EventKey: sixty,
			},
			PaidFact: true,
			PaidAllocationKeys: map[string]struct{}{
				forty.EventKey: {},
			},
		},
	}
	for i, malformed := range tests {
		if _, err := Apply(malformed, Command{Expire: true}); err != ErrInvalid {
			t.Fatalf("malformed paid keyset %d control error = %v", i, err)
		}
		facts := make([]Allocation, 0, len(malformed.Allocations))
		for _, fact := range malformed.Allocations {
			facts = append(facts, fact)
		}
		if _, err := applyClosedFacts(malformed, facts); err != ErrInvalid {
			t.Fatalf("malformed paid keyset %d rebuild error = %v", i, err)
		}
	}
}

func TestApplyCompleteSetCanonicalReplayAndConflictAreAtomic(t *testing.T) {
	fact := batchAllocation("tron:tx-a:0", big.NewInt(40))
	first, err := applyClosedFacts(base(100), []Allocation{fact, fact})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Aggregate.Allocations) != 1 || first.Aggregate.Version != 2 {
		t.Fatalf("canonical duplicate was not deduplicated: %+v", first)
	}

	replay, err := applyClosedFacts(first.Aggregate, []Allocation{fact, fact})
	if err != nil {
		t.Fatal(err)
	}
	if replay.Changed || replay.Aggregate.Version != first.Aggregate.Version {
		t.Fatalf("canonical replay changed aggregate: %+v", replay)
	}

	conflict := fact
	conflict.EvidenceFingerprint = "fp:different-canonical-evidence"
	before := fingerprint(first.Aggregate)
	if _, err := applyClosedFacts(first.Aggregate, []Allocation{
		batchAllocation("tron:tx-new:0", big.NewInt(60)),
		conflict,
	}); err != ErrInvalid {
		t.Fatalf("same-key different-fingerprint error = %v", err)
	}
	if fingerprint(first.Aggregate) != before || len(first.Aggregate.Allocations) != 1 {
		t.Fatal("failed batch mutated its input")
	}

	// A fingerprint is a binding, not permission to alter one of its bound
	// fields. Same key and fingerprint with a different amount is also corrupt.
	badBinding := fact
	badBinding.Amount = big.NewInt(41)
	if _, err := applyClosedFacts(first.Aggregate, []Allocation{badBinding}); err != ErrInvalid {
		t.Fatalf("same fingerprint with altered amount error = %v", err)
	}

	if _, err := applyClosedFacts(base(100), []Allocation{fact, conflict}); err != ErrInvalid {
		t.Fatalf("in-batch same-key conflict error = %v", err)
	}

	unconfirmed := batchAllocation("tron:unconfirmed:0", big.NewInt(60))
	unconfirmed.Status = Provisional
	if _, err := applyClosedFacts(first.Aggregate, []Allocation{unconfirmed}); err != ErrInvalid {
		t.Fatalf("unconfirmed fact error = %v", err)
	}
}

func TestApplyCompleteSetPostPaidExtraRequiresReviewWithoutSecondPaid(t *testing.T) {
	paidFact := batchAllocation("tron:paid:0", big.NewInt(100))
	paid, err := applyClosedFacts(base(100), []Allocation{paidFact})
	if err != nil {
		t.Fatal(err)
	}
	extra := batchAllocation("tron:extra:0", big.NewInt(1))
	result, err := applyClosedFacts(paid.Aggregate, []Allocation{extra, paidFact})
	if err != nil {
		t.Fatal(err)
	}
	if result.Aggregate.Status != ManualReview || !result.Aggregate.PaidFact ||
		result.EmitPaid || !result.RequireFulfillmentHold {
		t.Fatalf("post-paid batch result = %+v", result)
	}
	if result.Aggregate.Version != paid.Aggregate.Version+1 {
		t.Fatalf("version = %d, want one increment", result.Aggregate.Version)
	}
}

func TestApplyCompleteSetSupportsArbitraryPrecisionAtomicAmounts(t *testing.T) {
	expected := new(big.Int).Exp(big.NewInt(10), big.NewInt(80), nil)
	left := new(big.Int).Sub(new(big.Int).Set(expected), big.NewInt(7))
	in := Aggregate{
		Expected:           new(big.Int).Set(expected),
		ExpiresAt:          time.Unix(2000, 0),
		Status:             Pending,
		Version:            1,
		Allocations:        map[string]Allocation{},
		PaidAllocationKeys: map[string]struct{}{},
	}
	result, err := applyClosedFacts(in, []Allocation{
		batchAllocation("tron:huge:0", left),
		batchAllocation("tron:seven:0", big.NewInt(7)),
	})
	if err != nil {
		t.Fatal(err)
	}
	received, _ := Totals(result.Aggregate)
	if result.Aggregate.Status != Paid || received.Cmp(expected) != 0 {
		t.Fatalf("status=%s received=%s want=%s", result.Aggregate.Status, received, expected)
	}
}

func TestApplyCompleteSetIsIndependentOfPricingCurrency(t *testing.T) {
	// ApplyCompleteSet deliberately has no pricing-currency input. These labels model
	// USD, EUR and crypto-denominated orders; all reduce the same settlement-
	// asset atomic facts and therefore must produce the same funding result.
	pricingCurrencies := []string{"USD", "EUR", "USDT"}
	var reference Aggregate
	for i, currency := range pricingCurrencies {
		result, err := applyClosedFacts(base(100), []Allocation{
			batchAllocation("tron:currency-neutral:0", big.NewInt(100)),
		})
		if err != nil {
			t.Fatalf("%s: %v", currency, err)
		}
		if result.Aggregate.Status != Paid {
			t.Fatalf("%s: status=%s", currency, result.Aggregate.Status)
		}
		if i == 0 {
			reference = result.Aggregate
			continue
		}
		if !reflect.DeepEqual(result.Aggregate, reference) {
			t.Fatalf("pricing currency %s changed settlement reduction", currency)
		}
	}
}

func TestApplyCompleteSetProperties(t *testing.T) {
	property := func(seed uint64) bool {
		rng := rand.New(rand.NewSource(int64(seed)))
		count := rng.Intn(24) + 1
		facts := make([]Allocation, 0, count)
		total := new(big.Int)
		for i := 0; i < count; i++ {
			amount := big.NewInt(int64(rng.Intn(1_000_000) + 1))
			total.Add(total, amount)
			facts = append(facts, batchAllocation(
				"tron:property:"+big.NewInt(int64(i)).String()+":0",
				amount,
			))
		}
		expected := new(big.Int).Set(total)
		switch rng.Intn(3) {
		case 0:
			expected.Add(expected, big.NewInt(1))
		case 1:
			if expected.Cmp(big.NewInt(1)) > 0 {
				expected.Sub(expected, big.NewInt(1))
			}
		}
		in := Aggregate{
			Expected:           expected,
			ExpiresAt:          time.Unix(2000, 0),
			Status:             Pending,
			Version:            uint64(rng.Intn(100) + 1),
			Allocations:        map[string]Allocation{},
			PaidAllocationKeys: map[string]struct{}{},
		}
		permuted := append([]Allocation(nil), facts...)
		rng.Shuffle(len(permuted), func(i, j int) { permuted[i], permuted[j] = permuted[j], permuted[i] })
		left, leftErr := applyClosedFacts(in, facts)
		right, rightErr := applyClosedFacts(in, permuted)
		if leftErr != nil || rightErr != nil || !reflect.DeepEqual(left, right) {
			return false
		}
		if left.Aggregate.Version > in.Version+1 ||
			(left.Changed && left.Aggregate.Version != in.Version+1) ||
			(!left.Changed && left.Aggregate.Version != in.Version) {
			return false
		}
		received, confirmed := Totals(left.Aggregate)
		if received.Cmp(total) != 0 || confirmed.Cmp(total) != 0 {
			return false
		}
		replay, err := applyClosedFacts(left.Aggregate, permuted)
		if err != nil || replay.Changed || replay.Aggregate.Version != left.Aggregate.Version {
			return false
		}
		return true
	}
	if err := quick.Check(property, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatal(err)
	}
}

func TestApplyCompleteSetConflictProperty(t *testing.T) {
	property := func(seed uint64) bool {
		amount := big.NewInt(int64(seed%1_000_000) + 1)
		fact := batchAllocation("tron:conflict:0", amount)
		conflict := fact
		conflict.EvidenceFingerprint += ":different"
		in := base(2_000_000)
		before := fingerprint(in)
		_, err := applyClosedFacts(in, []Allocation{
			batchAllocation("tron:otherwise-valid:0", big.NewInt(1)),
			fact,
			conflict,
		})
		return err == ErrInvalid && fingerprint(in) == before && len(in.Allocations) == 0
	}
	if err := quick.Check(property, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatal(err)
	}
}
