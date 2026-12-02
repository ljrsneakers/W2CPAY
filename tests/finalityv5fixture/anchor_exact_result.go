package finalityv5fixture

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"math"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

// ExactResultAnchorChain is test-only signing material for exact-result
// interoperability fixtures. The private keys stay package-private and are
// never serialized by the fixture.
type ExactResultAnchorChain struct {
	TrustRaw             []byte
	TrustPin             string
	Trust                finalityflooranchor.TrustV1
	CurrentCheckpointRaw []byte
	CurrentCheckpoint    finalityflooranchor.CheckpointV1
	PrepareRaw           []byte
	Prepare              finalityflooranchor.PrepareV1
	NextCheckpointRaw    []byte
	NextCheckpoint       finalityflooranchor.CheckpointV1
	keys                 []ed25519.PrivateKey
}

// BuildExactResultAnchorChain reuses the deterministic, real Ed25519 anchor
// fixture signers in this package while allowing boundary epochs and Trust
// sequences. currentEpoch must leave room for the next Checkpoint in signed
// PostgreSQL bigint space.
func BuildExactResultAnchorChain(now time.Time, currentEpoch, trustSequence uint64) (ExactResultAnchorChain, error) {
	if currentEpoch == 0 || currentEpoch >= math.MaxInt64 || trustSequence == 0 || trustSequence > math.MaxInt64 {
		return ExactResultAnchorChain{}, errors.New("exact-result anchor fixture counter is outside signed bigint range")
	}
	now = now.UTC().Truncate(time.Microsecond)
	trustRaw, _, keys := anchor(now)
	trust, err := finalityflooranchor.ParseCanonicalTrustV1(trustRaw)
	if err != nil {
		return ExactResultAnchorChain{}, err
	}
	trust.Sequence = trustSequence
	trustRaw, err = finalityflooranchor.CanonicalTrustV1(trust)
	if err != nil {
		return ExactResultAnchorChain{}, err
	}

	zero := digest64Zero()
	previousCheckpoint := zero
	previousPrepare := zero
	if currentEpoch > 1 {
		previousCheckpoint = digest("exact-result-previous-checkpoint")
		previousPrepare = digest("exact-result-previous-prepare")
	}
	current := finalityflooranchor.CheckpointV1{
		Schema:                    finalityflooranchor.CheckpointSchemaV1,
		VerificationPolicyVersion: finalityflooranchor.PolicyVersionV1,
		WitnessSetID:              trust.WitnessSetID,
		Epoch:                     currentEpoch,
		FloorSHA256:               digest("exact-result-current-floor"),
		PreviousCheckpointSHA256:  previousCheckpoint,
		PrepareSHA256:             previousPrepare,
		IssuedAt:                  stamp(now.Add(-time.Minute)),
		ExpiresAt:                 stamp(now.Add(30 * time.Minute)),
	}
	signCheckpoint(&current, keys)
	currentRaw, err := finalityflooranchor.CanonicalCheckpointV1(current)
	if err != nil {
		return ExactResultAnchorChain{}, err
	}
	prepare := finalityflooranchor.PrepareV1{
		Schema:                    finalityflooranchor.PrepareSchemaV1,
		VerificationPolicyVersion: finalityflooranchor.PolicyVersionV1,
		WitnessSetID:              trust.WitnessSetID,
		CurrentCheckpointSHA256:   sha(currentRaw),
		CurrentEpoch:              currentEpoch,
		CurrentFloorSHA256:        current.FloorSHA256,
		NextEpoch:                 currentEpoch + 1,
		NextFloorSHA256:           digest("exact-result-next-floor"),
		HandoffReceiptSHA256:      digest("exact-result-handoff-receipt"),
		Operation:                 "commit-bundle",
		Nonce:                     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		IssuedAt:                  stamp(now.Add(-30 * time.Second)),
		ExpiresAt:                 stamp(now.Add(2 * time.Minute)),
	}
	signPrepare(&prepare, keys)
	prepareRaw, err := finalityflooranchor.CanonicalPrepareV1(prepare)
	if err != nil {
		return ExactResultAnchorChain{}, err
	}
	next := finalityflooranchor.CheckpointV1{
		Schema:                    finalityflooranchor.CheckpointSchemaV1,
		VerificationPolicyVersion: finalityflooranchor.PolicyVersionV1,
		WitnessSetID:              trust.WitnessSetID,
		Epoch:                     prepare.NextEpoch,
		FloorSHA256:               prepare.NextFloorSHA256,
		PreviousCheckpointSHA256:  sha(currentRaw),
		PrepareSHA256:             sha(prepareRaw),
		IssuedAt:                  stamp(now.Add(-10 * time.Second)),
		ExpiresAt:                 stamp(now.Add(30 * time.Minute)),
	}
	signCheckpoint(&next, keys)
	nextRaw, err := finalityflooranchor.CanonicalCheckpointV1(next)
	if err != nil {
		return ExactResultAnchorChain{}, err
	}

	return ExactResultAnchorChain{
		TrustRaw:             append([]byte(nil), trustRaw...),
		TrustPin:             sha(trustRaw),
		Trust:                trust,
		CurrentCheckpointRaw: append([]byte(nil), currentRaw...),
		CurrentCheckpoint:    current,
		PrepareRaw:           append([]byte(nil), prepareRaw...),
		Prepare:              prepare,
		NextCheckpointRaw:    append([]byte(nil), nextRaw...),
		NextCheckpoint:       next,
		keys:                 append([]ed25519.PrivateKey(nil), keys...),
	}, nil
}

// SignExactResultReceipt signs the exact receipt with the same independent
// threshold keys that signed this fixture's anchor chain. It delegates the
// canonical domain construction to the production candidate verifier package.
func (fixture ExactResultAnchorChain) SignExactResultReceipt(value finalityanchorsignedresultv2.SignedResultReceiptV2) ([]byte, error) {
	if len(fixture.keys) < int(fixture.Trust.Threshold) {
		return nil, errors.New("exact-result anchor fixture has insufficient signing keys")
	}
	value.Signatures = nil
	preimage, err := finalityanchorsignedresultv2.SigningPreimageV2(value)
	if err != nil {
		return nil, err
	}
	value.Signatures = make([]finalityanchorsignedresultv2.SignedResultReceiptSignatureV2, fixture.Trust.Threshold)
	for index := range value.Signatures {
		value.Signatures[index] = finalityanchorsignedresultv2.SignedResultReceiptSignatureV2{
			KeyID:     fixture.Trust.Keys[index].KeyID,
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.keys[index], preimage)),
		}
	}
	return finalityanchorsignedresultv2.CanonicalSignedResultReceiptV2(value)
}

func digest64Zero() string {
	return "0000000000000000000000000000000000000000000000000000000000000000"
}
