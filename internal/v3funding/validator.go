// Package v3funding is a pure, read-only oracle for locked PostgreSQL funding
// snapshots. It never authorizes or creates an allocation.
package v3funding

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"time"
)

var ErrIneligible = errors.New("v3 funding snapshot is ineligible")

type Atomic struct{ n *big.Int }

func ParseAtomic(s string) (Atomic, error) {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Sign() < 0 || (len(s) > 1 && s[0] == '0') || s == "" {
		return Atomic{}, errors.New("invalid canonical atomic amount")
	}
	return Atomic{n: n}, nil
}
func (a Atomic) String() string {
	if a.n == nil {
		return ""
	}
	return a.n.String()
}
func (a Atomic) Add(b Atomic) Atomic { return Atomic{n: new(big.Int).Add(a.n, b.n)} }
func (a Atomic) Cmp(b Atomic) int    { return a.n.Cmp(b.n) }

type Snapshot struct {
	Now                                                                     time.Time
	InvoiceID, IntentInvoiceID, ReservationInvoiceID                        string
	WalletID, InvoiceWalletID, ComplianceWalletID                           string
	WalletAddressCanonical, TransactionDestinationCanonical                 string
	AssetID, InvoiceAssetID, ReservationAssetID, TransactionAssetID         string
	TransactionID, ProvenanceTransactionID, FinalityTransactionID           string
	AggregationID, ProvenanceAggregationID, PromotionAggregationID          string
	ActivationID, ProvenanceActivationID, PromotionActivationID             string
	Network, ChainID, AssetCode, TokenStandard, Contract, CanonicalContract string
	Decimals                                                                int
	AssetActive, WalletActive, WalletOwnershipValid                         bool
	TransactionSuccess, TransactionConfirmed, TransactionFinalized          bool
	DiscoveryContractVersion                                                int
	CanonicalDigest, ProvenanceDigest                                       string
	AggregationStatus, AggregationResultDigest                              string
	ObservationPayloadDigestA, ObservationPayloadDigestB                    string
	ObservationManifestDigestA, ObservationManifestDigestB                  string
	ObservationEventDigestA, ObservationEventDigestB                        string
	ObservationProviderGroupA, ObservationProviderGroupB                    string
	ActivationProviderGroupA, ActivationProviderGroupB                      string
	ObservationManifestA, ObservationManifestB                              string
	OperatorIdentityA, OperatorIdentityB, TrustRootA, TrustRootB            string
	InfrastructureControlA, InfrastructureControlB                          string
	PromotionStatus, ActivationAttribution, ActivationRequestStatus         string
	ActivationValidFrom, ActivationValidUntil                               time.Time
	ActivationRevoked                                                       bool
	ManifestAID, ManifestBID                                                string
	ManifestAValidUntil, ManifestBValidUntil                                time.Time
	ManifestARevoked, ManifestBRevoked                                      bool
	IndependentObservations                                                 bool
	ObservationResultEqual                                                  bool
	CurrentPolicy, DecisionPolicy                                           bool
	FinalityStatus                                                          string
	FinalityDistinctGroups, FinalityRequiredGroups                          int
	FinalityFingerprintsEqual, CurrentProviderConfigs, ContradictionAbsent  bool
	ComplianceClear                                                         bool
	ComplianceCheckedAt, ComplianceValidUntil                               time.Time
	ComplianceCurrentCount                                                  int
	IntentCurrent, ReservationActive, ReservationTupleValid                 bool
	InvoiceStatus                                                           string
	BlockTimestamp, InvoiceCreatedAt, InvoiceExpiresAt                      time.Time
	Allocated, PriorAllocated, Expected                                     Atomic
	Sequence                                                                uint64
	EligibilityClass                                                        string
}

type Result struct {
	Outcome  string
	NewTotal Atomic
}

// ValidateInWindowReference validates only the reviewed IN_WINDOW reference
// model. Late and post-state funding remain fail-closed until their containment
// state machine is implemented with database tests.
func ValidateInWindowReference(s Snapshot) (Result, error) {
	windowOK := s.EligibilityClass == "IN_WINDOW" && !s.BlockTimestamp.Before(s.InvoiceCreatedAt) && !s.BlockTimestamp.After(s.InvoiceExpiresAt)
	bad := s.Now.IsZero() || s.Now.Location() == nil || s.InvoiceID == "" ||
		s.InvoiceID != s.IntentInvoiceID || s.InvoiceID != s.ReservationInvoiceID ||
		s.WalletID != s.InvoiceWalletID || s.WalletID != s.ComplianceWalletID ||
		s.WalletAddressCanonical == "" || s.WalletAddressCanonical != s.TransactionDestinationCanonical ||
		s.AssetID != s.InvoiceAssetID || s.AssetID != s.ReservationAssetID || s.AssetID != s.TransactionAssetID ||
		s.TransactionID == "" || s.TransactionID != s.ProvenanceTransactionID || s.TransactionID != s.FinalityTransactionID ||
		s.AggregationID == "" || s.AggregationID != s.ProvenanceAggregationID || s.AggregationID != s.PromotionAggregationID ||
		s.ActivationID == "" || s.ActivationID != s.ProvenanceActivationID || s.ActivationID != s.PromotionActivationID ||
		s.Network != "TRON" || s.ChainID != "mainnet" || s.AssetCode != "USDT" || s.TokenStandard != "TRC20" ||
		s.Contract != "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" || s.CanonicalContract != "41a614f803b6fd780986a42c78ec9c7f77e6ded13c" || s.Decimals != 6 || !s.AssetActive ||
		!s.WalletActive || !s.WalletOwnershipValid || !s.TransactionSuccess || !s.TransactionConfirmed || !s.TransactionFinalized || s.DiscoveryContractVersion != 3 ||
		s.CanonicalDigest == "" || s.CanonicalDigest != s.ProvenanceDigest || s.PromotionStatus != "PROMOTED" || s.ActivationAttribution != "EXACT" ||
		s.AggregationStatus != "COMMITTED" || s.AggregationResultDigest == "" || s.AggregationResultDigest != aggregateDigest(s.ObservationPayloadDigestA, s.ObservationPayloadDigestB) ||
		s.ObservationManifestDigestA == "" || s.ObservationManifestDigestA != s.ObservationManifestDigestB || s.ObservationEventDigestA == "" || s.ObservationEventDigestA != s.ObservationEventDigestB ||
		s.ObservationProviderGroupA == "" || s.ObservationProviderGroupA == s.ObservationProviderGroupB || s.ObservationProviderGroupA != s.ActivationProviderGroupA || s.ObservationProviderGroupB != s.ActivationProviderGroupB ||
		s.ObservationManifestA == "" || s.ObservationManifestA == s.ObservationManifestB || s.ObservationManifestA != s.ManifestAID || s.ObservationManifestB != s.ManifestBID ||
		s.OperatorIdentityA == "" || s.OperatorIdentityA == s.OperatorIdentityB || s.TrustRootA == "" || s.TrustRootA == s.TrustRootB || s.InfrastructureControlA == "" || s.InfrastructureControlA == s.InfrastructureControlB ||
		s.ActivationRequestStatus != "ATTESTED" || s.ActivationRevoked || s.Now.Before(s.ActivationValidFrom) || !s.Now.Before(s.ActivationValidUntil) ||
		s.ManifestAID == "" || s.ManifestBID == "" || s.ManifestAID == s.ManifestBID || s.ManifestARevoked || s.ManifestBRevoked || !s.Now.Before(s.ManifestAValidUntil) || !s.Now.Before(s.ManifestBValidUntil) ||
		!s.IndependentObservations || !s.ObservationResultEqual || !s.CurrentPolicy || !s.DecisionPolicy || s.FinalityStatus != "SATISFIED" ||
		s.FinalityRequiredGroups < 2 || s.FinalityDistinctGroups < s.FinalityRequiredGroups || !s.FinalityFingerprintsEqual || !s.CurrentProviderConfigs || !s.ContradictionAbsent ||
		!s.ComplianceClear || s.ComplianceCurrentCount != 1 || s.ComplianceCheckedAt.After(s.Now) || !s.Now.Before(s.ComplianceValidUntil) ||
		!s.IntentCurrent || !s.ReservationActive || !s.ReservationTupleValid || !validInvoiceStatus(s.InvoiceStatus) || !windowOK ||
		s.Allocated.n == nil || s.Allocated.n.Sign() <= 0 || s.PriorAllocated.n == nil || s.Expected.n == nil || s.Expected.n.Sign() <= 0 || s.Sequence == 0 || !validEligibility(s.EligibilityClass)
	if bad {
		return Result{}, ErrIneligible
	}
	total := s.PriorAllocated.Add(s.Allocated)
	outcome := "PARTIAL"
	if total.Cmp(s.Expected) == 0 {
		outcome = "EXACT"
	} else if total.Cmp(s.Expected) > 0 {
		outcome = "OVERPAID"
	}
	return Result{Outcome: outcome, NewTotal: total}, nil
}

func aggregateDigest(a, b string) string {
	left, errA := hex.DecodeString(a)
	right, errB := hex.DecodeString(b)
	if errA != nil || errB != nil || len(left) != sha256.Size || len(right) != sha256.Size {
		return ""
	}
	joined := make([]byte, 0, 2*sha256.Size)
	joined = append(joined, left...)
	joined = append(joined, right...)
	sum := sha256.Sum256(joined)
	return hex.EncodeToString(sum[:])
}

func validEligibility(v string) bool {
	return v == "IN_WINDOW"
}
func validInvoiceStatus(v string) bool {
	switch v {
	case "PENDING", "PARTIAL", "CONFIRMING":
		return true
	}
	return false
}
