package chainscanner

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

func TestTRONSourceFactoryFencesProviderCredential(t *testing.T) {
	key := []byte("provider-secret-key-123")
	digest := sha256.Sum256(key)
	ref := "secret://discovery/trongrid-a-v1"
	factory, err := NewTRONSourceFactoryWithAuth(ProviderAuth{Scheme: "API_KEY_HEADER", CredentialRef: ref, APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	claim := validScannerClaim(1)
	claim.AuthScheme = "API_KEY_HEADER"
	claim.CredentialSecretRef = &ref
	claim.CredentialFingerprint = digest[:]
	wrong := sha256.Sum256([]byte("different-secret-key"))
	claim.CredentialFingerprint = wrong[:]
	if _, err = factory.Open(claim); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("credential mismatch error=%v", err)
	}
	claim.CredentialFingerprint = digest[:]
	other := "secret://discovery/trongrid-b-v1"
	claim.CredentialSecretRef = &other
	if _, err = factory.Open(claim); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("reference mismatch error=%v", err)
	}
}

type discoveryHeadEvidenceStub struct {
	valid              bool
	block              tron.BlockReference
	timestamp          time.Time
	networkIdentity    string
	networkDigest      [32]byte
	headEnvelopeDigest [32]byte
	heightHeaderDigest [32]byte
}

func (stub discoveryHeadEvidenceStub) Valid() bool {
	return stub.valid
}

func (stub discoveryHeadEvidenceStub) Block() tron.BlockReference {
	return stub.block
}

func (stub discoveryHeadEvidenceStub) BlockTimestamp() time.Time {
	return stub.timestamp
}

func (stub discoveryHeadEvidenceStub) NetworkIdentity() string {
	return stub.networkIdentity
}

func (stub discoveryHeadEvidenceStub) NetworkResponseHash() [32]byte {
	return stub.networkDigest
}

func (stub discoveryHeadEvidenceStub) HeadResponseHash() [32]byte {
	return stub.headEnvelopeDigest
}

func (stub discoveryHeadEvidenceStub) HeaderResponseHash() [32]byte {
	return stub.heightHeaderDigest
}

func TestProjectDiscoveryHeadPreservesHeadEnvelopeDigest(t *testing.T) {
	const headNumber = uint64(115)
	blockHash, err := tron.ParseBlockHash(
		scannerBlockHash(headNumber, 0x71),
	)
	if err != nil {
		t.Fatal(err)
	}
	block, err := tron.NewBlockReference(headNumber, blockHash)
	if err != nil {
		t.Fatal(err)
	}
	headEnvelopeDigest := scannerDigest(0x72)
	heightHeaderDigest := scannerDigest(0x73)
	head, err := projectDiscoveryHead(discoveryHeadEvidenceStub{
		valid:              true,
		block:              block,
		timestamp:          scannerFixtureNow,
		networkIdentity:    tron.MainnetCheckpointIdentity,
		networkDigest:      scannerDigest(0x74),
		headEnvelopeDigest: headEnvelopeDigest,
		heightHeaderDigest: heightHeaderDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !head.Valid() ||
		head.HeadResponseSHA256 != headEnvelopeDigest ||
		head.HeadResponseSHA256 == heightHeaderDigest {
		t.Fatalf(
			"projected digest = %x; want head=%x, height-header=%x",
			head.HeadResponseSHA256,
			headEnvelopeDigest,
			heightHeaderDigest,
		)
	}
}
