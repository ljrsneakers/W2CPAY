// Package paymentmodel is the executable reference model for the authoritative
// invoice aggregate. It is deliberately pure: database code can use it as an
// oracle, but it owns no persistence and performs no side effects.
package paymentmodel

import (
	"errors"
	"math/big"
	"sort"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/paidkeyset"
)

type Status string

const (
	Pending      Status = "PENDING"
	Partial      Status = "PARTIAL"
	Confirming   Status = "CONFIRMING"
	Paid         Status = "PAID"
	Overpaid     Status = "OVERPAID"
	Expired      Status = "EXPIRED"
	Cancelled    Status = "CANCELLED"
	ManualReview Status = "MANUAL_REVIEW"
	Refunded     Status = "REFUNDED"
)

type AllocationStatus string

const (
	// Provisional, Rejected and Revoked are retained only so decoders can reject
	// legacy or untrusted inputs explicitly. The Schema56 funding oracle accepts
	// confirmed allocations only; observed finality belongs to chain evidence,
	// not to the invoice money aggregate.
	Provisional AllocationStatus = "PROVISIONAL"
	Confirmed   AllocationStatus = "CONFIRMED"
	Rejected    AllocationStatus = "REJECTED"
	Revoked     AllocationStatus = "REVOKED"
)

type Allocation struct {
	// EventKey is network:txid:event_index and is globally unique.
	EventKey string
	// EvidenceFingerprint binds the canonical asset, contract, destination,
	// amount, block identity/time and independent-finality evidence. A replay of
	// the same EventKey must carry the same fingerprint byte-for-byte.
	EvidenceFingerprint string
	Amount              *big.Int
	Status              AllocationStatus
	BlockTime           time.Time
}

type Aggregate struct {
	Expected    *big.Int
	ExpiresAt   time.Time
	Status      Status
	Version     uint64
	Allocations map[string]Allocation
	// PaidFact is monotonic. In SQL it is derived from immutable history: an
	// invoice_status_history row whose to_status is PAID; it is not a side table.
	PaidFact           bool
	PaidAllocationKeys map[string]struct{}
	FinalityConflict   bool
	ExpiredByClock     bool
}

type Command struct {
	// Allocation is retained so legacy decoders fail closed. Apply rejects every
	// non-nil value: authoritative money may enter only via ApplyCompleteSet.
	Allocation       *Allocation
	RevokeEventKey   string
	Expire           bool
	FinalityConflict bool
}

// CompleteSetProof is the caller's explicit assertion that facts were read in
// the same SERIALIZABLE database transaction that holds the invoice row lock,
// and that the query materialized the complete result without pagination.
//
// These fields do not acquire a lock. A persistence adapter must satisfy the
// contract and retry the complete read-and-apply operation after any database
// serialization or compare-and-swap failure.
type CompleteSetProof struct {
	SerializableTransaction bool
	InvoiceRowLockHeld      bool
	Unpaginated             bool
}

type Result struct {
	Aggregate              Aggregate
	Changed                bool
	StatusChanged          bool
	EmitPaid               bool
	RequireFulfillmentHold bool
	// PaidGenerationBudgetExceeded means the complete confirmed set was exact,
	// but could not be represented inside the reviewed immutable PAID keyset
	// budget. Money remains allocated and the invoice is contained for review;
	// no historical PAID fact or payment.paid event may be created.
	PaidGenerationBudgetExceeded bool
}

var ErrInvalid = errors.New("invalid payment aggregate command")

func Apply(in Aggregate, cmd Command) (Result, error) {
	if cmd.Allocation != nil {
		return Result{}, ErrInvalid
	}
	a, err := cloneAndValidate(in)
	if err != nil {
		return Result{}, err
	}
	oldStatus, oldFingerprint := a.Status, fingerprint(a)
	if cmd.RevokeEventKey != "" {
		_, ok := a.Allocations[cmd.RevokeEventKey]
		if !ok {
			return Result{}, ErrInvalid
		}
		// A reorg/finality contradiction never rewrites or removes paid money
		// evidence. It appends reconciliation evidence outside this pure model
		// and makes the aggregate unsafe for automatic fulfillment.
		a.FinalityConflict = true
	}
	if cmd.Expire {
		a.ExpiredByClock = true
	}
	if cmd.FinalityConflict {
		a.FinalityConflict = true
	}
	result := reduce(in, a, oldStatus, oldFingerprint)
	// Control commands may reconcile or expire an existing aggregate, but only
	// ApplyCompleteSet may establish the monotonic paid fact.
	if result.Aggregate.PaidFact != in.PaidFact {
		return Result{}, ErrInvalid
	}
	return result, nil
}

// ApplyCompleteSet atomically validates the complete closed set of confirmed
// chain facts visible for an invoice and reduces the invoice exactly once. It
// must never receive a page, delta, or individually discovered transfer.
//
// Facts contain only settlement-asset atomic amounts: pricing currency is
// intentionally outside this funding oracle, so fiat- and crypto-denominated
// orders share this path. Input order and duplicate canonical replays do not
// affect the result. A missing pre-existing fact or any same-EventKey conflict
// rejects the whole set.
func ApplyCompleteSet(in Aggregate, proof CompleteSetProof, facts []Allocation) (Result, error) {
	if !proof.valid() {
		return Result{}, ErrInvalid
	}
	a, err := cloneAndValidate(in)
	if err != nil {
		return Result{}, err
	}
	oldStatus, oldFingerprint := a.Status, fingerprint(a)
	if err := mergeCompleteSet(&a, facts); err != nil {
		return Result{}, err
	}
	return reduce(in, a, oldStatus, oldFingerprint), nil
}

func (p CompleteSetProof) valid() bool {
	return p.SerializableTransaction && p.InvoiceRowLockHeld && p.Unpaginated
}

func reduce(in, a Aggregate, oldStatus Status, oldFingerprint string) Result {
	received, confirmed, late, newAfterPaid := totals(a)
	anomaly := oldStatus == ManualReview || a.FinalityConflict || late || newAfterPaid ||
		((oldStatus == Cancelled || oldStatus == Expired) && received.Sign() > 0)
	paidGenerationBudgetExceeded := !a.PaidFact &&
		confirmed.Cmp(a.Expected) == 0 &&
		len(activeKeys(a)) > paidkeyset.MaxAllocationKeys
	if a.PaidFact {
		if anomaly || confirmed.Cmp(a.Expected) < 0 {
			a.Status = ManualReview
		} else {
			a.Status = Paid
		}
	} else {
		switch {
		case anomaly:
			a.Status = ManualReview
		case oldStatus == Cancelled:
			a.Status = Cancelled
		case received.Sign() == 0 && a.ExpiredByClock:
			a.Status = Expired
		case received.Sign() == 0:
			a.Status = Pending
		case received.Cmp(a.Expected) < 0 && a.ExpiredByClock:
			a.Status = ManualReview
		case received.Cmp(a.Expected) < 0:
			a.Status = Partial
		case received.Cmp(a.Expected) > 0:
			a.Status = Overpaid
		default:
			if paidGenerationBudgetExceeded {
				a.Status = ManualReview
			} else {
				paidKeys := activeKeys(a)
				a.Status = Paid
				a.PaidFact = true
				a.PaidAllocationKeys = paidKeys
			}
		}
	}
	changed := oldFingerprint != fingerprint(a)
	if changed {
		a.Version++
	}
	return Result{Aggregate: a, Changed: changed, StatusChanged: oldStatus != a.Status,
		EmitPaid:                     !in.PaidFact && a.PaidFact,
		RequireFulfillmentHold:       (a.PaidFact && a.Status == ManualReview) || paidGenerationBudgetExceeded,
		PaidGenerationBudgetExceeded: paidGenerationBudgetExceeded}
}

func mergeCompleteSet(a *Aggregate, facts []Allocation) error {
	normalized := make([]Allocation, len(facts))
	for i, fact := range facts {
		if !validConfirmedAllocation(fact) {
			return ErrInvalid
		}
		fact.Amount = new(big.Int).Set(fact.Amount)
		fact.BlockTime = fact.BlockTime.UTC()
		normalized[i] = fact
	}
	sort.Slice(normalized, func(i, j int) bool {
		left, right := normalized[i], normalized[j]
		if left.EventKey != right.EventKey {
			return left.EventKey < right.EventKey
		}
		if left.EvidenceFingerprint != right.EvidenceFingerprint {
			return left.EvidenceFingerprint < right.EvidenceFingerprint
		}
		if amountOrder := left.Amount.Cmp(right.Amount); amountOrder != 0 {
			return amountOrder < 0
		}
		if left.Status != right.Status {
			return left.Status < right.Status
		}
		return left.BlockTime.Before(right.BlockTime)
	})

	// Validate every fact and conflict before mutating the cloned aggregate.
	// This makes rejection atomic even when a valid new fact precedes a conflict.
	canonical := normalized[:0]
	for _, fact := range normalized {
		if len(canonical) > 0 && canonical[len(canonical)-1].EventKey == fact.EventKey {
			if !sameAllocation(canonical[len(canonical)-1], fact) {
				return ErrInvalid
			}
			continue
		}
		canonical = append(canonical, fact)
	}
	closedSet := make(map[string]Allocation, len(canonical))
	for _, fact := range canonical {
		closedSet[fact.EventKey] = fact
		if prior, ok := a.Allocations[fact.EventKey]; ok && !sameAllocation(prior, fact) {
			return ErrInvalid
		}
	}
	for key, prior := range a.Allocations {
		fact, present := closedSet[key]
		if !present || !sameAllocation(prior, fact) {
			return ErrInvalid
		}
	}
	for _, fact := range canonical {
		if _, replay := a.Allocations[fact.EventKey]; !replay {
			a.Allocations[fact.EventKey] = fact
		}
	}
	return nil
}

func validConfirmedAllocation(v Allocation) bool {
	return v.EventKey != "" && v.EvidenceFingerprint != "" &&
		v.Amount != nil && v.Amount.Sign() > 0 &&
		v.Status == Confirmed && !v.BlockTime.IsZero()
}

func sameAllocation(left, right Allocation) bool {
	return left.EventKey == right.EventKey &&
		left.EvidenceFingerprint == right.EvidenceFingerprint &&
		left.Amount.Cmp(right.Amount) == 0 &&
		left.Status == right.Status &&
		left.BlockTime.Equal(right.BlockTime)
}

func Totals(a Aggregate) (received, confirmed *big.Int) {
	received, confirmed, _, _ = totals(a)
	return
}

func cloneAndValidate(in Aggregate) (Aggregate, error) {
	if in.Expected == nil || in.Expected.Sign() <= 0 || in.Version == 0 {
		return Aggregate{}, ErrInvalid
	}
	if (in.Status == Paid && !in.PaidFact) || in.Status == Refunded {
		return Aggregate{}, ErrInvalid
	}
	a := in
	a.Expected = new(big.Int).Set(in.Expected)
	a.Allocations = make(map[string]Allocation, len(in.Allocations))
	for k, v := range in.Allocations {
		if k != v.EventKey || !validConfirmedAllocation(v) {
			return Aggregate{}, ErrInvalid
		}
		v.Amount = new(big.Int).Set(v.Amount)
		v.BlockTime = v.BlockTime.UTC()
		a.Allocations[k] = v
	}
	a.PaidAllocationKeys = make(map[string]struct{}, len(in.PaidAllocationKeys))
	for k := range in.PaidAllocationKeys {
		if _, ok := a.Allocations[k]; !ok {
			return Aggregate{}, ErrInvalid
		}
		a.PaidAllocationKeys[k] = struct{}{}
	}
	if (!a.PaidFact && len(a.PaidAllocationKeys) != 0) || (a.PaidFact && len(a.PaidAllocationKeys) == 0) {
		return Aggregate{}, ErrInvalid
	}
	if a.PaidFact {
		paidTotal := new(big.Int)
		for key := range a.PaidAllocationKeys {
			paidTotal.Add(paidTotal, a.Allocations[key].Amount)
		}
		if paidTotal.Cmp(a.Expected) != 0 {
			return Aggregate{}, ErrInvalid
		}
	}
	return a, nil
}

func totals(a Aggregate) (received, confirmed *big.Int, late, newAfterPaid bool) {
	received, confirmed = new(big.Int), new(big.Int)
	for k, v := range a.Allocations {
		if v.Status != Confirmed {
			continue
		}
		received.Add(received, v.Amount)
		confirmed.Add(confirmed, v.Amount)
		if v.BlockTime.After(a.ExpiresAt) {
			late = true
		}
		if a.PaidFact {
			if _, ok := a.PaidAllocationKeys[k]; !ok {
				newAfterPaid = true
			}
		}
	}
	return
}

func activeKeys(a Aggregate) map[string]struct{} {
	r := map[string]struct{}{}
	for k, v := range a.Allocations {
		if v.Status == Confirmed {
			r[k] = struct{}{}
		}
	}
	return r
}

func fingerprint(a Aggregate) string {
	keys := make([]string, 0, len(a.Allocations))
	for k := range a.Allocations {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s := string(a.Status) + "|" + a.Expected.String()
	for _, k := range keys {
		v := a.Allocations[k]
		s += "|" + k + ":" + v.EvidenceFingerprint + ":" + v.Amount.String() + ":" + string(v.Status) + ":" + v.BlockTime.UTC().Format(time.RFC3339Nano)
	}
	paidKeys := make([]string, 0, len(a.PaidAllocationKeys))
	for k := range a.PaidAllocationKeys {
		paidKeys = append(paidKeys, k)
	}
	sort.Strings(paidKeys)
	for _, k := range paidKeys {
		s += "|paid:" + k
	}
	return s + "|" + bools(a.PaidFact, a.FinalityConflict, a.ExpiredByClock)
}
func bools(v ...bool) string {
	b := make([]byte, len(v))
	for i, x := range v {
		if x {
			b[i] = '1'
		} else {
			b[i] = '0'
		}
	}
	return string(b)
}
