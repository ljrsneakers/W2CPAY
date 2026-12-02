package finalityattestor

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

func TestCollectorConstructorsAndInputBoundary(t *testing.T) {
	collector, err := NewTRONCollector()
	if err != nil || collector == nil || collector.now == nil ||
		collector.observe == nil {
		t.Fatalf("NewTRONCollector() = %+v, %v", collector, err)
	}
	if _, err := newTRONCollector(nil, collector.observe); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("newTRONCollector(nil now) error = %v", err)
	}
	if _, err := newTRONCollector(time.Now, nil); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("newTRONCollector(nil observe) error = %v", err)
	}

	var nilCollector *TRONCollector
	_, failure := nilCollector.Collect(
		context.Background(),
		validClaim(t),
	)
	assertFailure(t, failure, OutcomePermanentFailure, "INVALID_CLAIM")

	claim := validClaim(t)
	called := false
	testCollector, err := newTRONCollector(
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
	_, failure = testCollector.Collect(nil, claim)
	assertFailure(t, failure, OutcomePermanentFailure, "INVALID_CLAIM")
	if called {
		t.Fatal("nil context crossed the collector trust boundary")
	}

	claim.LeaseExpiresAt = fixtureNow
	_, failure = testCollector.Collect(context.Background(), claim)
	assertFailure(t, failure, OutcomeTransientFailure, "LEASE_EXPIRED")
	if called {
		t.Fatal("expired claim reached the RPC observer")
	}
}

func TestCollectorFailsClosedForInvalidRPCAndObservationWindows(t *testing.T) {
	t.Run("nil rpc evidence", func(t *testing.T) {
		claim := validClaim(t)
		collector := mustCollector(t, fixtureNow, func(
			context.Context,
			Claim,
		) (verifiedTRONEvidence, error) {
			return nil, nil
		})
		_, failure := collector.Collect(context.Background(), claim)
		assertFailure(
			t,
			failure,
			OutcomePermanentFailure,
			"INVALID_RPC_EVIDENCE",
		)
	})

	t.Run("invalid rpc evidence", func(t *testing.T) {
		claim := validClaim(t)
		collector := mustCollector(t, fixtureNow, func(
			context.Context,
			Claim,
		) (verifiedTRONEvidence, error) {
			return fakeVerifiedTRONEvidence{}, nil
		})
		_, failure := collector.Collect(context.Background(), claim)
		assertFailure(
			t,
			failure,
			OutcomePermanentFailure,
			"INVALID_RPC_EVIDENCE",
		)
	})

	t.Run("wrong trust domain", func(t *testing.T) {
		claim := validClaim(t)
		otherClaim := claim
		otherClaim.TrustDomain = "provider-b.example"
		source := fixtureRPCFinalityEvidence(
			t,
			otherClaim,
			fixtureNow,
			100,
		)
		collector := mustCollector(t, fixtureNow, func(
			context.Context,
			Claim,
		) (verifiedTRONEvidence, error) {
			return source, nil
		})
		_, failure := collector.Collect(context.Background(), claim)
		assertFailure(
			t,
			failure,
			OutcomePermanentFailure,
			"INVALID_RPC_EVIDENCE",
		)
	})

	t.Run("stale observation", func(t *testing.T) {
		claim := validClaim(t)
		claim.BlockTimestamp = fixtureNow.Add(-10 * time.Minute)
		source := fixtureRPCFinalityEvidence(
			t,
			claim,
			fixtureNow.Add(-claim.AttestationMaxAge-time.Millisecond),
			100,
		)
		collector := mustCollector(t, fixtureNow, func(
			context.Context,
			Claim,
		) (verifiedTRONEvidence, error) {
			return source, nil
		})
		_, failure := collector.Collect(context.Background(), claim)
		assertFailure(
			t,
			failure,
			OutcomeTransientFailure,
			"STALE_OBSERVATION",
		)
	})

	t.Run("future observation", func(t *testing.T) {
		claim := validClaim(t)
		source := fixtureRPCFinalityEvidence(
			t,
			claim,
			fixtureNow.Add(claim.MaxFutureSkew+time.Millisecond),
			100,
		)
		collector := mustCollector(t, fixtureNow, func(
			context.Context,
			Claim,
		) (verifiedTRONEvidence, error) {
			return source, nil
		})
		_, failure := collector.Collect(context.Background(), claim)
		assertFailure(
			t,
			failure,
			OutcomeTransientFailure,
			"STALE_OBSERVATION",
		)
	})

	t.Run("lease expires during rpc", func(t *testing.T) {
		claim := validClaim(t)
		claim.LeaseExpiresAt = fixtureNow.Add(time.Second)
		source := fixtureRPCFinalityEvidence(
			t,
			claim,
			fixtureNow,
			100,
		)
		var calls int
		collector, err := newTRONCollector(
			func() time.Time {
				calls++
				if calls == 1 {
					return fixtureNow
				}
				return fixtureNow.Add(2 * time.Second)
			},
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
		_, failure := collector.Collect(context.Background(), claim)
		assertFailure(
			t,
			failure,
			OutcomeTransientFailure,
			"LEASE_EXPIRED",
		)
	})
}

func TestClassifyRPCFailureHasBoundedSecurityTaxonomy(t *testing.T) {
	tests := []struct {
		name    string
		ctx     context.Context
		err     error
		outcome ProbeOutcome
		code    string
	}{
		{
			"deadline error",
			context.Background(),
			context.DeadlineExceeded,
			OutcomeTransientFailure,
			"RPC_TIMEOUT",
		},
		{
			"not found",
			context.Background(),
			tron.ErrRPCTransactionNotFound,
			OutcomeTransientFailure,
			"RPC_NOT_FOUND_UNATTESTED",
		},
		{
			"not solidified",
			context.Background(),
			tron.ErrRPCNotSolidified,
			OutcomeTransientFailure,
			"RPC_NOT_SOLIDIFIED",
		},
		{
			"request failed",
			context.Background(),
			tron.ErrRPCRequestFailed,
			OutcomeTransientFailure,
			"RPC_UNAVAILABLE",
		},
		{
			"wrong network",
			context.Background(),
			tron.ErrRPCWrongNetwork,
			OutcomePermanentFailure,
			"RPC_WRONG_NETWORK",
		},
		{
			"transaction failed",
			context.Background(),
			tron.ErrRPCTransactionFailed,
			OutcomePermanentFailure,
			"RPC_EVIDENCE_CONFLICT",
		},
		{
			"invalid rpc config",
			context.Background(),
			tron.ErrInvalidRPCConfiguration,
			OutcomePermanentFailure,
			"INVALID_PROVIDER_CONFIG",
		},
		{
			"invalid transport",
			context.Background(),
			tron.ErrInvalidSecureRPCTransport,
			OutcomePermanentFailure,
			"INVALID_PROVIDER_CONFIG",
		},
		{
			"invalid response",
			context.Background(),
			tron.ErrInvalidRPCResponse,
			OutcomePermanentFailure,
			"INVALID_RPC_RESPONSE",
		},
		{
			"unknown",
			context.Background(),
			errors.New("opaque provider failure"),
			OutcomeTransientFailure,
			"RPC_FAILURE",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertFailure(
				t,
				classifyRPCFailure(test.ctx, test.err),
				test.outcome,
				test.code,
			)
		})
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	assertFailure(
		t,
		classifyRPCFailure(cancelled, errors.New("ignored")),
		OutcomeTransientFailure,
		"CONTEXT_CANCELED",
	)
}

func TestCollectorDigestBindsEveryRawRPCResponse(t *testing.T) {
	claim := validClaim(t)
	base := fixtureRPCFinalityEvidence(t, claim, fixtureNow, 100)
	first := aggregateRPCResponseDigest(base)
	if !nonzeroBytes(first[:]) {
		t.Fatal("aggregate response digest is zero")
	}
	if repeated := aggregateRPCResponseDigest(base); repeated != first {
		t.Fatal("identical RPC response set changed digest")
	}

	mutations := map[string]func(*fakeVerifiedTRONEvidence){
		"network": func(evidence *fakeVerifiedTRONEvidence) {
			evidence.network = sha256.Sum256([]byte("other network"))
		},
		"head": func(evidence *fakeVerifiedTRONEvidence) {
			evidence.head = sha256.Sum256([]byte("other head"))
		},
		"block": func(evidence *fakeVerifiedTRONEvidence) {
			evidence.block = sha256.Sum256([]byte("other block"))
		},
		"receipt": func(evidence *fakeVerifiedTRONEvidence) {
			evidence.receipt = sha256.Sum256([]byte("other receipt"))
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := base
			mutate(&changed)
			if aggregateRPCResponseDigest(changed) == first {
				t.Fatal("changed RPC response reused aggregate digest")
			}
		})
	}

	projected, err := projectRPCFinalityEvidence(claim, base)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := projectRPCFinalityEvidence(claim, base)
	if err != nil {
		t.Fatal(err)
	}
	if projected.ExternalAttestationID != repeated.ExternalAttestationID {
		t.Fatal("same evidence is not idempotent")
	}
	changed := projected
	changed.RawResponseDigestSHA256 =
		append([]byte(nil), projected.RawResponseDigestSHA256...)
	changed.RawResponseDigestSHA256[0] ^= 0xff
	if externalAttestationID(claim, changed) ==
		projected.ExternalAttestationID {
		t.Fatal("external id does not bind aggregate response digest")
	}
}

func TestProjectRPCFinalityEvidenceRejectsInvalidSources(t *testing.T) {
	claim := validClaim(t)
	if _, err := projectRPCFinalityEvidence(claim, nil); !errors.Is(
		err,
		ErrInvalidContract,
	) {
		t.Fatalf("nil source error = %v", err)
	}
	if _, err := projectRPCFinalityEvidence(
		claim,
		fakeVerifiedTRONEvidence{},
	); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("invalid source error = %v", err)
	}
}

func TestObserveSecureRPCRejectsUnsupportedBoundaryBeforeNetwork(t *testing.T) {
	collector, err := NewTRONCollector()
	if err != nil {
		t.Fatal(err)
	}
	claim := validClaim(t)
	claim.AuthScheme = "API_KEY_HEADER"
	if _, err := collector.observeSecureRPC(
		context.Background(),
		claim,
	); !errors.Is(err, tron.ErrInvalidRPCConfiguration) {
		t.Fatalf("unsupported auth error = %v", err)
	}
	claim = validClaim(t)
	claim.EndpointURL = "://malformed"
	if _, err := collector.observeSecureRPC(
		context.Background(),
		claim,
	); !errors.Is(err, tron.ErrInvalidRPCConfiguration) {
		t.Fatalf("malformed endpoint error = %v", err)
	}
}

func mustCollector(
	t *testing.T,
	now time.Time,
	observe observeTRON,
) *TRONCollector {
	t.Helper()
	collector, err := newTRONCollector(
		func() time.Time { return now },
		observe,
	)
	if err != nil {
		t.Fatal(err)
	}
	return collector
}

func assertFailure(
	t *testing.T,
	failure *Failure,
	outcome ProbeOutcome,
	code string,
) {
	t.Helper()
	if failure == nil ||
		failure.Outcome != outcome ||
		failure.Code != code ||
		!failure.valid() {
		t.Fatalf(
			"failure = %+v, want outcome=%s code=%s",
			failure,
			outcome,
			code,
		)
	}
}
