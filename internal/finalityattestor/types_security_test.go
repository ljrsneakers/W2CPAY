package finalityattestor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestClaimValidateV1RejectsSecurityBoundaryViolations(t *testing.T) {
	secretRef := "secret://provider/key"
	zeroFingerprint := make([]byte, 32)
	tests := map[string]func(*Claim){
		"transaction identity": func(claim *Claim) {
			claim.BlockchainTransactionID = "not-a-uuid"
		},
		"provider group identity": func(claim *Claim) {
			claim.ProviderGroupID = "not-a-uuid"
		},
		"provider group version": func(claim *Claim) {
			claim.ProviderGroupVersion = 0
		},
		"provider identity": func(claim *Claim) {
			claim.ProviderID = "not-a-uuid"
		},
		"provider version": func(claim *Claim) {
			claim.ProviderVersion = 0
		},
		"endpoint identity": func(claim *Claim) {
			claim.EndpointID = "not-a-uuid"
		},
		"endpoint version": func(claim *Claim) {
			claim.EndpointVersion = 0
		},
		"http endpoint": func(claim *Claim) {
			claim.EndpointURL = "http://provider-a.example/"
		},
		"endpoint path": func(claim *Claim) {
			claim.EndpointURL = "https://provider-a.example/wallet"
		},
		"endpoint credentials": func(claim *Claim) {
			claim.EndpointURL = "https://user@provider-a.example/"
		},
		"endpoint port": func(claim *Claim) {
			claim.EndpointURL = "https://provider-a.example:443/"
		},
		"endpoint query": func(claim *Claim) {
			claim.EndpointURL = "https://provider-a.example/?key=value"
		},
		"private endpoint suffix": func(claim *Claim) {
			claim.EndpointURL = "https://provider.local/"
		},
		"metadata endpoint": func(claim *Claim) {
			claim.EndpointURL = "https://metadata.google.internal/"
		},
		"connect timeout too short": func(claim *Claim) {
			claim.ConnectTimeout = 99 * time.Millisecond
		},
		"connect timeout too long": func(claim *Claim) {
			claim.ConnectTimeout = 11 * time.Second
		},
		"request before connect timeout": func(claim *Claim) {
			claim.RequestTimeout = claim.ConnectTimeout - time.Millisecond
		},
		"request timeout too long": func(claim *Claim) {
			claim.RequestTimeout = 31 * time.Second
		},
		"response cap too small": func(claim *Claim) {
			claim.MaxResponseBytes = 1023
		},
		"response cap too large": func(claim *Claim) {
			claim.MaxResponseBytes = maximumResponseBytes + 1
		},
		"redirect enabled": func(claim *Claim) {
			claim.MaxRedirects = 1
		},
		"unsupported authentication": func(claim *Claim) {
			claim.AuthScheme = "API_KEY_HEADER"
		},
		"credential reference": func(claim *Claim) {
			claim.CredentialSecretRef = &secretRef
		},
		"credential fingerprint": func(claim *Claim) {
			claim.CredentialFingerprint = zeroFingerprint
		},
		"policy version": func(claim *Claim) {
			claim.PolicyVersion = 0
		},
		"attestation age too short": func(claim *Claim) {
			claim.AttestationMaxAge = 9 * time.Second
		},
		"attestation age too long": func(claim *Claim) {
			claim.AttestationMaxAge = time.Hour + time.Second
		},
		"negative future skew": func(claim *Claim) {
			claim.MaxFutureSkew = -time.Second
		},
		"future skew too large": func(claim *Claim) {
			claim.MaxFutureSkew = 5*time.Minute + time.Second
		},
		"negative not found margin": func(claim *Claim) {
			claim.NotFoundMarginBlocks = -1
		},
		"not found margin too large": func(claim *Claim) {
			claim.NotFoundMarginBlocks = 1001
		},
		"wrong network": func(claim *Claim) {
			claim.Network = "ETHEREUM"
		},
		"wrong chain": func(claim *Claim) {
			claim.ChainID = "nile"
		},
		"wrong checkpoint": func(claim *Claim) {
			claim.ExpectedNetworkIdentity = "TRON/mainnet#1/bad"
		},
		"noncanonical transaction id": func(claim *Claim) {
			claim.TxID = strings.Repeat("0", 63) + "A"
		},
		"negative event index": func(claim *Claim) {
			claim.EventIndex = -1
		},
		"zero block number": func(claim *Claim) {
			claim.BlockNumber = 0
		},
		"block hash height mismatch": func(claim *Claim) {
			claim.BlockNumber++
		},
		"submillisecond block timestamp": func(claim *Claim) {
			claim.BlockTimestamp = claim.BlockTimestamp.Add(time.Microsecond)
		},
		"wrong token": func(claim *Claim) {
			claim.TokenContract = "TWrongContract"
		},
		"wrong token bytes": func(claim *Claim) {
			claim.TokenContractCanonical[1] ^= 0xff
		},
		"invalid from address": func(claim *Claim) {
			claim.FromAddressCanonical[0] = 0x42
		},
		"invalid to address": func(claim *Claim) {
			claim.ToAddressCanonical = claim.ToAddressCanonical[:20]
		},
		"zero amount": func(claim *Claim) {
			claim.AmountAtomic = "0"
		},
		"noncanonical amount": func(claim *Claim) {
			claim.AmountAtomic = "01"
		},
		"lease owner": func(claim *Claim) {
			claim.LeaseOwner = "not-a-uuid"
		},
		"lease generation": func(claim *Claim) {
			claim.LeaseGeneration = 0
		},
		"lease expiry": func(claim *Claim) {
			claim.LeaseExpiresAt = time.Time{}
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			claim := validClaim(t)
			mutate(&claim)
			if err := claim.ValidateV1(); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("ValidateV1() error = %v", err)
			}
		})
	}
}

func TestEvidenceValidForRejectsUntrustedOrMalformedEvidence(t *testing.T) {
	tests := map[string]func(*Evidence){
		"missing external id": func(evidence *Evidence) {
			evidence.ExternalAttestationID = ""
		},
		"oversized external id": func(evidence *Evidence) {
			evidence.ExternalAttestationID =
				strings.Repeat("a", maximumExternalID+1)
		},
		"external id whitespace": func(evidence *Evidence) {
			evidence.ExternalAttestationID = " attestation"
		},
		"external id control": func(evidence *Evidence) {
			evidence.ExternalAttestationID = "attestation\n"
		},
		"negative result": func(evidence *Evidence) {
			evidence.ObservationResult = "NOT_FOUND"
		},
		"network identity": func(evidence *Evidence) {
			evidence.NetworkIdentity = "TRON/mainnet#1/bad"
		},
		"head before solidified": func(evidence *Evidence) {
			evidence.ProviderHeadNumber =
				evidence.SolidifiedHeadNumber - 1
		},
		"bad provider head": func(evidence *Evidence) {
			evidence.ProviderHeadHash = strings.Repeat("0", 64)
		},
		"bad solidified head": func(evidence *Evidence) {
			evidence.SolidifiedHeadHash = strings.Repeat("0", 64)
		},
		"missing transaction block number": func(evidence *Evidence) {
			evidence.TransactionBlockNumber = nil
		},
		"missing transaction block hash": func(evidence *Evidence) {
			evidence.TransactionBlockHash = nil
		},
		"missing block timestamp": func(evidence *Evidence) {
			evidence.BlockTimestamp = nil
		},
		"bad transaction block": func(evidence *Evidence) {
			*evidence.TransactionBlockHash = strings.Repeat("0", 64)
		},
		"bad block timestamp": func(evidence *Evidence) {
			*evidence.BlockTimestamp =
				evidence.BlockTimestamp.Add(time.Microsecond)
		},
		"missing receipt success": func(evidence *Evidence) {
			evidence.ReceiptSuccess = nil
		},
		"failed receipt": func(evidence *Evidence) {
			*evidence.ReceiptSuccess = false
		},
		"missing token": func(evidence *Evidence) {
			evidence.TokenContract = nil
		},
		"wrong token": func(evidence *Evidence) {
			*evidence.TokenContract = "TWrongContract"
		},
		"missing amount": func(evidence *Evidence) {
			evidence.AmountAtomic = nil
		},
		"invalid amount": func(evidence *Evidence) {
			*evidence.AmountAtomic = "-1"
		},
		"wrong transaction": func(evidence *Evidence) {
			evidence.TxID = strings.Repeat("f", 64)
		},
		"wrong event": func(evidence *Evidence) {
			evidence.EventIndex++
		},
		"transaction not solidified": func(evidence *Evidence) {
			evidence.SolidifiedHeadNumber =
				*evidence.TransactionBlockNumber - 1
			evidence.SolidifiedHeadHash = fixtureBlockHash(
				t,
				uint64(evidence.SolidifiedHeadNumber),
				0x33,
			).String()
		},
		"same-height hash mismatch": func(evidence *Evidence) {
			evidence.SolidifiedHeadNumber =
				*evidence.TransactionBlockNumber
			evidence.SolidifiedHeadHash = fixtureBlockHash(
				t,
				uint64(evidence.SolidifiedHeadNumber),
				0x99,
			).String()
		},
		"wrong transfer topic": func(evidence *Evidence) {
			evidence.TransferTopic[0] ^= 0xff
		},
		"wrong canonical token": func(evidence *Evidence) {
			evidence.TokenContractCanonical[1] ^= 0xff
		},
		"bad from address": func(evidence *Evidence) {
			evidence.FromAddressCanonical[0] = 0x42
		},
		"bad to address": func(evidence *Evidence) {
			evidence.ToAddressCanonical = nil
		},
		"short receipt digest": func(evidence *Evidence) {
			evidence.ReceiptDigestSHA256 = evidence.ReceiptDigestSHA256[:31]
		},
		"zero receipt digest": func(evidence *Evidence) {
			evidence.ReceiptDigestSHA256 = make([]byte, 32)
		},
		"short raw digest": func(evidence *Evidence) {
			evidence.RawResponseDigestSHA256 =
				evidence.RawResponseDigestSHA256[:31]
		},
		"zero raw digest": func(evidence *Evidence) {
			evidence.RawResponseDigestSHA256 = make([]byte, 32)
		},
		"zero observed time": func(evidence *Evidence) {
			evidence.ObservedAt = time.Time{}
		},
		"submicrosecond observed time": func(evidence *Evidence) {
			evidence.ObservedAt = evidence.ObservedAt.Add(time.Nanosecond)
		},
		"observed before block": func(evidence *Evidence) {
			evidence.ObservedAt =
				evidence.BlockTimestamp.Add(-time.Millisecond)
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			claim := validClaim(t)
			evidence := validEvidence(t, claim)
			mutate(&evidence)
			if evidence.validFor(claim) {
				t.Fatal("malformed evidence was accepted")
			}
		})
	}
}

func TestTypeHelpersRejectAmbiguousValues(t *testing.T) {
	if validProviderHostname("127.0.0.1") ||
		validProviderHostname("provider.localhost") ||
		validProviderHostname("instance-data.ec2.internal") ||
		validProviderHostname("provider.home") ||
		validProviderHostname("provider.lan") {
		t.Fatal("local or metadata provider hostname was accepted")
	}
	if validAtomicAmount("") ||
		validAtomicAmount("00") ||
		validAtomicAmount("+1") ||
		validAtomicAmount(strings.Repeat("9", 79)) {
		t.Fatal("ambiguous or oversized atomic amount was accepted")
	}
	if durationMilliseconds(-time.Second) != 0 ||
		durationMilliseconds(1500*time.Microsecond) != 2 ||
		durationMilliseconds(20*time.Minute) != 600000 {
		t.Fatal("duration conversion is not bounded and ceil-rounded")
	}

	successCode := "MUST_NOT_EXIST"
	if validCompletion(Completion{
		Outcome:   OutcomeSuccess,
		ErrorCode: &successCode,
	}) ||
		validCompletion(Completion{
			Outcome: OutcomeTransientFailure,
		}) ||
		validCompletion(Completion{
			Outcome:   OutcomePermanentFailure,
			ErrorCode: stringPointer("bad code"),
		}) ||
		validCompletion(Completion{
			Outcome: OutcomeSuccess,
			Latency: -time.Nanosecond,
		}) ||
		validCompletion(Completion{
			Outcome: OutcomeSuccess,
			Latency: 10*time.Minute + time.Nanosecond,
		}) {
		t.Fatal("invalid completion was accepted")
	}

	var typedNilCollector *TRONCollector
	if !isNilDependency(typedNilCollector) ||
		isNilDependency(struct{}{}) ||
		!isNilDependency((context.Context)(nil)) {
		t.Fatal("typed nil dependency detection is inconsistent")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(cancelled.Err(), context.Canceled) {
		t.Fatal("invalid cancellation fixture")
	}
}
