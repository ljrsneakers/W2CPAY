package paymentmodel

import (
	"math/big"
	"math/rand"
	"testing"
	"testing/quick"
	"time"
)

func base(n int64) Aggregate {
	return Aggregate{Expected: big.NewInt(n), ExpiresAt: time.Unix(2000, 0), Status: Pending, Version: 1, Allocations: map[string]Allocation{}, PaidAllocationKeys: map[string]struct{}{}}
}
func alloc(k string, n int64, s AllocationStatus) *Allocation {
	return &Allocation{EventKey: k, EvidenceFingerprint: "fp:" + k, Amount: big.NewInt(n), Status: s, BlockTime: time.Unix(1000, 0)}
}
func closedSetProof() CompleteSetProof {
	return CompleteSetProof{SerializableTransaction: true, InvoiceRowLockHeld: true, Unpaginated: true}
}
func applyComplete(in Aggregate, allocations ...*Allocation) (Result, error) {
	facts := make([]Allocation, len(allocations))
	for i, allocation := range allocations {
		facts[i] = *allocation
	}
	return ApplyCompleteSet(in, closedSetProof(), facts)
}

func TestSplitPaymentConfirmedOnly(t *testing.T) {
	a := base(100)
	r, err := applyComplete(a, alloc("a", 40, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	if r.Aggregate.Status != Partial {
		t.Fatal(r.Aggregate.Status)
	}
	if _, err := applyComplete(r.Aggregate, alloc("a", 40, Confirmed), alloc("b", 60, Provisional)); err != ErrInvalid {
		t.Fatalf("provisional allocation error = %v", err)
	}
	r, err = applyComplete(r.Aggregate, alloc("a", 40, Confirmed), alloc("b", 60, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	if r.Aggregate.Status != Paid || !r.EmitPaid || !r.Aggregate.PaidFact {
		t.Fatal(r)
	}
	received, confirmed := Totals(r.Aggregate)
	if received.Cmp(big.NewInt(100)) != 0 || confirmed.Cmp(received) != 0 {
		t.Fatalf("received=%s confirmed=%s", received, confirmed)
	}
}

func TestOverpaidNeverSignals(t *testing.T) {
	r, err := applyComplete(base(100), alloc("a", 101, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	if r.Aggregate.Status != Overpaid || r.EmitPaid || r.Aggregate.PaidFact {
		t.Fatal(r)
	}
}

func TestLateAndPostPaidExtraHold(t *testing.T) {
	a := base(100)
	late := alloc("late", 100, Confirmed)
	late.BlockTime = time.Unix(2001, 0)
	r, err := applyComplete(a, late)
	if err != nil {
		t.Fatal(err)
	}
	if r.Aggregate.Status != ManualReview || r.EmitPaid {
		t.Fatal(r)
	}
	paid := alloc("paid", 100, Confirmed)
	r, err = applyComplete(base(100), paid)
	if err != nil {
		t.Fatal(err)
	}
	r, err = applyComplete(r.Aggregate, paid, alloc("extra", 1, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Aggregate.PaidFact || r.Aggregate.Status != ManualReview || !r.RequireFulfillmentHold || r.EmitPaid {
		t.Fatal(r)
	}
}

func TestReorgCannotErasePaidFact(t *testing.T) {
	r, err := applyComplete(base(100), alloc("a", 100, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	r, err = Apply(r.Aggregate, Command{RevokeEventKey: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Aggregate.PaidFact || r.Aggregate.Status != ManualReview || !r.RequireFulfillmentHold {
		t.Fatal(r)
	}
	received, confirmed := Totals(r.Aggregate)
	if received.Cmp(big.NewInt(100)) != 0 || confirmed.Cmp(received) != 0 {
		t.Fatal("reconciliation conflict rewrote immutable money")
	}
}

func TestReplayIsNoOpAndCancelledPaymentIsReview(t *testing.T) {
	fact := alloc("a", 40, Confirmed)
	r, err := applyComplete(base(100), fact)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := applyComplete(r.Aggregate, fact)
	if err != nil {
		t.Fatal(err)
	}
	if replay.Changed || replay.Aggregate.Version != r.Aggregate.Version {
		t.Fatal(replay)
	}
	conflict := alloc("a", 41, Confirmed)
	if _, err := applyComplete(r.Aggregate, conflict); err != ErrInvalid {
		t.Fatalf("same-key conflict error = %v", err)
	}
	conflict = alloc("a", 40, Confirmed)
	conflict.EvidenceFingerprint = "different-canonical-fact"
	if _, err := applyComplete(r.Aggregate, conflict); err != ErrInvalid {
		t.Fatalf("same-key evidence conflict error = %v", err)
	}
	a := base(100)
	a.Status = Cancelled
	r, err = applyComplete(a, alloc("late-after-cancel", 100, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	if r.Aggregate.Status != ManualReview || r.EmitPaid {
		t.Fatal(r)
	}
}

func TestExpiredPredecessorFundingCannotReestablishPaid(t *testing.T) {
	expired, err := Apply(base(100), Command{Expire: true})
	if err != nil {
		t.Fatal(err)
	}
	if expired.Aggregate.Status != Expired || !expired.Aggregate.ExpiredByClock {
		t.Fatalf("invalid expired predecessor: %+v", expired.Aggregate)
	}

	tests := []struct {
		name   string
		amount int64
	}{
		{name: "partial", amount: 40},
		{name: "exact", amount: 100},
		{name: "overpaid", amount: 101},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, applyErr := applyComplete(
				expired.Aggregate,
				alloc("after-expiry-"+test.name, test.amount, Confirmed),
			)
			if applyErr != nil {
				t.Fatal(applyErr)
			}
			if result.Aggregate.Status != ManualReview || result.Aggregate.PaidFact || result.EmitPaid {
				t.Fatalf("expired predecessor accepted funding: %+v", result)
			}
			received, confirmed := Totals(result.Aggregate)
			if received.Cmp(big.NewInt(test.amount)) != 0 || confirmed.Cmp(received) != 0 {
				t.Fatalf("expired review lost immutable money: received=%s confirmed=%s", received, confirmed)
			}
		})
	}
}

func TestManualReviewPredecessorIsAbsorbingForAutomaticReduction(t *testing.T) {
	prePaid := base(100)
	prePaid.Status = ManualReview
	result, err := applyComplete(prePaid, alloc("review-exact", 100, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	if result.Aggregate.Status != ManualReview || result.Aggregate.PaidFact || result.EmitPaid {
		t.Fatalf("pre-paid review automatically recovered: %+v", result)
	}

	paid, err := applyComplete(base(100), alloc("paid", 100, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	postPaid := paid.Aggregate
	postPaid.Status = ManualReview
	replay, err := applyComplete(postPaid, alloc("paid", 100, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	if replay.Aggregate.Status != ManualReview || !replay.Aggregate.PaidFact || replay.EmitPaid {
		t.Fatalf("post-paid review automatically recovered: %+v", replay)
	}
}

func TestSingleAllocationApplyAlwaysRejectedButControlCommandsRemain(t *testing.T) {
	in := base(100)
	before := fingerprint(in)
	if _, err := Apply(in, Command{Allocation: alloc("single", 100, Confirmed), Expire: true}); err != ErrInvalid {
		t.Fatalf("single allocation Apply error = %v", err)
	}
	if fingerprint(in) != before {
		t.Fatal("rejected single allocation mutated input")
	}

	expired, err := Apply(in, Command{Expire: true})
	if err != nil {
		t.Fatal(err)
	}
	if expired.Aggregate.Status != Expired || expired.Aggregate.Version != in.Version+1 {
		t.Fatalf("expire control result = %+v", expired)
	}
	conflict, err := Apply(in, Command{FinalityConflict: true})
	if err != nil {
		t.Fatal(err)
	}
	if conflict.Aggregate.Status != ManualReview || !conflict.Aggregate.FinalityConflict {
		t.Fatalf("finality control result = %+v", conflict)
	}

	partial, err := applyComplete(in, alloc("partial", 40, Confirmed))
	if err != nil {
		t.Fatal(err)
	}
	partialExpired, err := Apply(partial.Aggregate, Command{Expire: true})
	if err != nil {
		t.Fatal(err)
	}
	beforeReceived, _ := Totals(partial.Aggregate)
	afterReceived, _ := Totals(partialExpired.Aggregate)
	if beforeReceived.Cmp(afterReceived) != 0 || partialExpired.Aggregate.Status != ManualReview {
		t.Fatalf("expire control changed money: before=%s after=%s result=%+v", beforeReceived, afterReceived, partialExpired)
	}

	// Even a structurally loadable legacy state cannot use a control command to
	// establish PaidFact; it must be rebuilt through the explicit closed-set API.
	legacy := base(100)
	legacy.Status = Confirming
	legacyFact := alloc("legacy", 100, Confirmed)
	legacy.Allocations[legacyFact.EventKey] = *legacyFact
	if _, err := Apply(legacy, Command{Expire: true}); err != ErrInvalid {
		t.Fatalf("control established paid fact, error = %v", err)
	}
}

func TestProperties(t *testing.T) {
	p := func(seed uint64) bool {
		rng := rand.New(rand.NewSource(int64(seed)))
		a := base(int64(rng.Intn(1000) + 1))
		last := a.Version
		everPaid := false
		paidEvents := 0
		facts := make([]*Allocation, 0, 50)
		for i := 0; i < 50; i++ {
			k := string(rune('a' + i))
			facts = append(facts, alloc(k, int64(rng.Intn(1000)+1), Confirmed))
			r, e := applyComplete(a, facts...)
			if e != nil {
				return false
			}
			if r.Aggregate.Version <= last {
				return false
			}
			if everPaid && !r.Aggregate.PaidFact {
				return false
			}
			if r.EmitPaid {
				paidEvents++
			}
			everPaid = everPaid || r.Aggregate.PaidFact
			last = r.Aggregate.Version
			a = r.Aggregate
		}
		return paidEvents <= 1
	}
	if err := quick.Check(p, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatal(err)
	}
}
