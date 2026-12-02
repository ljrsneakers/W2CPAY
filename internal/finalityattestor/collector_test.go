package finalityattestor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

func TestClaimValidateV1MirrorsProviderTrustBoundary(t *testing.T) {
	valid := validClaim(t)
	if err := valid.ValidateV1(); err != nil {
		t.Fatalf("valid claim rejected: %v", err)
	}

	tests := map[string]string{
		"too short":        "a.b",
		"missing dot":      "provider",
		"uppercase":        "Provider.example",
		"leading hyphen":   "-a.example",
		"trailing hyphen":  "a-.example",
		"empty label":      "a..example",
		"oversized label":  strings.Repeat("a", 64) + ".example",
		"oversized domain": strings.Repeat("a.", 59) + "abcd",
	}
	for name, trustDomain := range tests {
		t.Run(name, func(t *testing.T) {
			claim := valid
			claim.TrustDomain = trustDomain
			if err := claim.ValidateV1(); !errors.Is(
				err,
				ErrInvalidContract,
			) {
				t.Fatalf(
					"ValidateV1(%q) error = %v",
					trustDomain,
					err,
				)
			}
		})
	}
}

func TestCollectorProjectsStrictRPCObservation(t *testing.T) {
	claim := validClaim(t)
	source := fixtureRPCFinalityEvidence(
		t,
		claim,
		fixtureNow,
		101,
	)
	collector, err := newTRONCollector(
		func() time.Time { return fixtureNow },
		func(
			context.Context,
			Claim,
		) (verifiedTRONEvidence, error) {
			return source, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	evidence, failure := collector.Collect(
		context.Background(),
		claim,
	)
	if failure != nil {
		t.Fatalf("Collect() failure = %+v", failure)
	}
	if !evidence.validFor(claim) {
		t.Fatal("projected evidence is invalid")
	}
	if evidence.AmountAtomic == nil ||
		*evidence.AmountAtomic != "101" ||
		*evidence.AmountAtomic == claim.AmountAtomic {
		t.Fatalf(
			"provider observation was overwritten by discovery claim: %+v",
			evidence.AmountAtomic,
		)
	}
	if evidence.ProviderHeadNumber != evidence.SolidifiedHeadNumber ||
		evidence.ProviderHeadHash != evidence.SolidifiedHeadHash {
		t.Fatal("solidified endpoint head projection is inconsistent")
	}
	if len(evidence.ReceiptDigestSHA256) != 32 ||
		len(evidence.RawResponseDigestSHA256) != 32 {
		t.Fatal("response evidence digests are missing")
	}
}

func TestExternalAttestationIDBindsObservedAt(t *testing.T) {
	claim := validClaim(t)
	firstSource := fixtureRPCFinalityEvidence(
		t,
		claim,
		fixtureNow,
		100,
	)
	secondSource := fixtureRPCFinalityEvidence(
		t,
		claim,
		fixtureNow.Add(time.Microsecond),
		100,
	)
	first, err := projectRPCFinalityEvidence(claim, firstSource)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := projectRPCFinalityEvidence(claim, firstSource)
	if err != nil {
		t.Fatal(err)
	}
	second, err := projectRPCFinalityEvidence(claim, secondSource)
	if err != nil {
		t.Fatal(err)
	}
	nextLease := claim
	nextLease.LeaseGeneration++
	nextLeaseEvidence, err := projectRPCFinalityEvidence(
		nextLease,
		firstSource,
	)
	if err != nil {
		t.Fatal(err)
	}
	if first.ExternalAttestationID != replayed.ExternalAttestationID {
		t.Fatal("identical evidence did not retain its idempotency key")
	}
	if first.ExternalAttestationID == second.ExternalAttestationID {
		t.Fatal(
			"distinct observation times reused an external attestation id",
		)
	}
	if first.ExternalAttestationID ==
		nextLeaseEvidence.ExternalAttestationID {
		t.Fatal("distinct leases reused an external attestation id")
	}
}

func TestCollectorFailsClosedForUnsupportedCredentials(t *testing.T) {
	claim := validClaim(t)
	claim.AuthScheme = "API_KEY_HEADER"
	secretReference := "secret://tron/provider-a"
	claim.CredentialSecretRef = &secretReference
	claim.CredentialFingerprint = make([]byte, 32)
	called := false
	collector, err := newTRONCollector(
		func() time.Time { return fixtureNow },
		func(
			context.Context,
			Claim,
		) (verifiedTRONEvidence, error) {
			called = true
			return nil, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, failure := collector.Collect(context.Background(), claim)
	if failure == nil ||
		failure.Outcome != OutcomePermanentFailure ||
		failure.Code != "INVALID_CLAIM" ||
		called {
		t.Fatalf("unexpected credential boundary result: %+v", failure)
	}
}

func TestRPCNotFoundIsNeverFabricatedAsAttestation(t *testing.T) {
	claim := validClaim(t)
	collector, err := newTRONCollector(
		func() time.Time { return fixtureNow },
		func(
			context.Context,
			Claim,
		) (verifiedTRONEvidence, error) {
			return nil, tron.ErrRPCTransactionNotFound
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	evidence, failure := collector.Collect(
		context.Background(),
		claim,
	)
	if evidence.ExternalAttestationID != "" ||
		failure == nil ||
		failure.Outcome != OutcomeTransientFailure ||
		failure.Code != "RPC_NOT_FOUND_UNATTESTED" {
		t.Fatalf(
			"unexpected NOT_FOUND handling: evidence=%+v failure=%+v",
			evidence,
			failure,
		)
	}
}

func TestRPCDeadlineHasBoundedFailureCode(t *testing.T) {
	ctx, cancel := context.WithDeadline(
		context.Background(),
		time.Now().Add(-time.Second),
	)
	defer cancel()
	failure := classifyRPCFailure(ctx, context.DeadlineExceeded)
	if failure.Outcome != OutcomeTransientFailure ||
		failure.Code != "RPC_TIMEOUT" {
		t.Fatalf("deadline classification = %+v", failure)
	}
}
