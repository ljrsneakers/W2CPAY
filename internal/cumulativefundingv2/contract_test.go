package cumulativefundingv2

import (
	"encoding/hex"
	"testing"
	"time"
)

var goldenRequestID = RequestID{
	0x01, 0x8f, 0x12, 0x34, 0x56, 0x78, 0x7a, 0xbc,
	0x8d, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
}

func TestResultPartitionIsExactAndOverflowSafe(t *testing.T) {
	valid := []Result{
		{},
		{Examined: 5, Partial: 1, Paid: 1, Overpaid: 1, ManualReviewed: 1, Skipped: 1},
		{Examined: 100, Skipped: 100},
	}
	for _, result := range valid {
		if !result.Valid(100) {
			t.Fatalf("valid result rejected: %+v", result)
		}
	}
	invalid := []Result{
		{Examined: -1},
		{Examined: 101, Skipped: 101},
		{Examined: 1, Partial: 1, Paid: 1},
		{Examined: 1, Partial: -1, Skipped: 2},
		{Examined: 1, Partial: int64(^uint64(0) >> 1), Skipped: 2},
		{Examined: 2, Partial: 1},
	}
	for _, result := range invalid {
		if result.Valid(100) {
			t.Fatalf("invalid result accepted: %+v", result)
		}
	}
	if (Result{}).Valid(0) || (Result{}).Valid(MaxBatchSize+1) {
		t.Fatal("invalid batch limit accepted")
	}
}

func TestProofDigestGoldenVector(t *testing.T) {
	proof := goldenProof()
	digest, err := ComputeProofDigest(proof)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(digest[:]), "0b397ce7b746b56d178a02ae34e763a2bcff786f50ba67550ece002e278d52e2"; got != want {
		t.Fatalf("digest = %s; want %s", got, want)
	}
	proof.ProofDigest = digest
	if !proof.ValidFor(proof.RequestID, proof.Limit, proof.Result) {
		t.Fatal("valid golden proof rejected")
	}

	proof.Result.Skipped = 0
	if proof.ValidFor(goldenRequestID, 100, proof.Result) {
		t.Fatal("changed result accepted with old proof digest")
	}
}

func TestProofRejectsInvalidIdentityVersionsAndZeroEffects(t *testing.T) {
	proof := goldenProof()
	if _, err := ComputeProofDigest(proof); err != nil {
		t.Fatal(err)
	}
	proof.RequestID = RequestID{}
	if _, err := ComputeProofDigest(proof); err != ErrInvalidContract {
		t.Fatalf("zero request error = %v", err)
	}

	proof = goldenProof()
	proof.ABIVersion++
	if _, err := ComputeProofDigest(proof); err != ErrInvalidContract {
		t.Fatalf("ABI drift error = %v", err)
	}
	proof = goldenProof()
	proof.EffectsDigest = [32]byte{}
	if _, err := ComputeProofDigest(proof); err != ErrInvalidContract {
		t.Fatalf("zero effects error = %v", err)
	}
}

func goldenProof() Proof {
	proof := Proof{
		RequestID:       goldenRequestID,
		Limit:           100,
		Result:          Result{Examined: 5, Partial: 1, Paid: 1, Overpaid: 1, ManualReviewed: 1, Skipped: 1},
		ABIVersion:      ExpectedABIVersion,
		EvidenceVersion: ExpectedEvidenceVersion,
		CommittedAt:     time.Unix(1, 0).UTC(),
	}
	for index := range proof.EffectsDigest {
		proof.EffectsDigest[index] = byte(index)
	}
	return proof
}
