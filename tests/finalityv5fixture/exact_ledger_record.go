package finalityv5fixture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

const exactLedgerFixtureTimeFormat = "2006-01-02T15:04:05.000000Z"

var exactLedgerFixtureZeroDigest = strings.Repeat("0", sha256.Size*2)

// ExactLedgerPrepareRecord contains a fully signed, canonical Record and the
// exact state/request bytes needed by PostgreSQL integration fixtures. It is
// test-only and carries no production authorization or private signing key.
type ExactLedgerPrepareRecord struct {
	Record              finalityanchorexactledgerv2.RecordV2
	CanonicalRequestRaw []byte
	BeforeStateRaw      []byte
	BeforeStateSHA256   string
	AfterStateRaw       []byte
	AfterStateSHA256    string
	PrincipalBinding    string
}

// BuildExactLedgerPrepareRecord executes the real exact-ledger Engine against
// a minimal in-memory test transaction. The Engine, canonical parsers and real
// threshold signatures construct the Record; the fixture never hand-assembles
// record JSON.
func BuildExactLedgerPrepareRecord(
	now time.Time,
	principalID string,
	idempotencyKey string,
	stateNamespace string,
) (ExactLedgerPrepareRecord, error) {
	result := ExactLedgerPrepareRecord{}
	now = now.UTC().Truncate(time.Microsecond)
	chain, err := BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		return result, err
	}
	binding := exactLedgerFixtureDigest([]byte("exact-ledger-fixture-binding:" + principalID))
	pending := exactLedgerFixtureDigest([]byte("exact-ledger-fixture-pending:" + stateNamespace))
	current := exactLedgerFixtureDigest(chain.CurrentCheckpointRaw)
	prepare := exactLedgerFixtureDigest(chain.PrepareRaw)
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch:         chain.Prepare.CurrentEpoch,
			CurrentFloorSHA256:   chain.Prepare.CurrentFloorSHA256,
			NextEpoch:            chain.Prepare.NextEpoch,
			NextFloorSHA256:      chain.Prepare.NextFloorSHA256,
			HandoffReceiptSHA256: chain.Prepare.HandoffReceiptSHA256,
			PendingStateSHA256:   pending,
			TransitionOperation:  chain.Prepare.Operation,
		},
	)
	if err != nil {
		return result, err
	}
	request := finalityanchorexactresultv2.RequestV2{
		Schema:                       finalityanchorexactresultv2.RequestSchemaV2,
		RequestID:                    "request.fixture.prepare",
		IdempotencyKey:               idempotencyKey,
		Operation:                    finalityanchorexactresultv2.OperationPrepare,
		StateNamespace:               stateNamespace,
		PrincipalBindingSHA256:       binding,
		ExpectedStateSequence:        1,
		ExpectedCheckpointSHA256:     current,
		ExpectedPendingPrepareSHA256: exactLedgerFixtureZeroDigest,
		EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256:               exactLedgerFixtureDigest(evidence),
		Evidence:                     evidence,
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(request)
	if err != nil {
		return result, err
	}
	requestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		return result, err
	}
	responseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(
		finalityanchorexactresultv2.ResponseV2{
			Schema:                  finalityanchorexactresultv2.ResponseSchemaV2,
			RequestID:               request.RequestID,
			IdempotencyKey:          request.IdempotencyKey,
			Operation:               request.Operation,
			MutationRequestSHA256:   requestSHA,
			Status:                  finalityanchorexactresultv2.StatusOK,
			ArtifactType:            finalityflooranchor.PrepareSchemaV1,
			ArtifactSHA256:          prepare,
			ArtifactBase64:          base64.RawURLEncoding.EncodeToString(chain.PrepareRaw),
			WitnessStateSequence:    2,
			CurrentCheckpointSHA256: current,
			PendingPrepareSHA256:    prepare,
		},
	)
	if err != nil {
		return result, err
	}
	receipt := finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                          finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion:       finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:                    chain.Trust.WitnessSetID,
		AnchorTrustStoreSHA256:          chain.TrustPin,
		AnchorTrustSequence:             chain.Trust.Sequence,
		StateNamespace:                  stateNamespace,
		PrincipalBindingSHA256:          binding,
		AuthorizationGeneration:         3,
		RequestID:                       request.RequestID,
		IdempotencyKey:                  request.IdempotencyKey,
		MutationOperation:               request.Operation,
		TransitionOperation:             chain.Prepare.Operation,
		MutationRequestSHA256:           requestSHA,
		RequestEvidenceSchema:           request.EvidenceSchema,
		RequestEvidenceSHA256:           request.EvidenceSHA256,
		ArtifactType:                    finalityflooranchor.PrepareSchemaV1,
		ArtifactSHA256:                  prepare,
		BeforeStateSequence:             1,
		AfterStateSequence:              2,
		BeforeCurrentCheckpointSHA256:   current,
		BeforePendingPrepareSHA256:      exactLedgerFixtureZeroDigest,
		BeforePendingStateSHA256:        exactLedgerFixtureZeroDigest,
		AfterCurrentCheckpointSHA256:    current,
		AfterPendingPrepareSHA256:       prepare,
		AfterPendingStateSHA256:         pending,
		AfterPendingTransitionOperation: chain.Prepare.Operation,
	}
	before, err := finalityanchorexactledgerv2.NewStateV2(
		finalityanchorexactledgerv2.StateFieldsV2{
			StateNamespace:          stateNamespace,
			Sequence:                1,
			CurrentCheckpointSHA256: current,
			PendingPrepareSHA256:    exactLedgerFixtureZeroDigest,
			PendingStateSHA256:      exactLedgerFixtureZeroDigest,
		},
	)
	if err != nil {
		return result, err
	}
	policy, err := finalityanchorexactledgerv2.NewProtectedVerificationV2(
		finalityanchorexactledgerv2.ProtectedVerificationFieldsV2{
			PrincipalID:                      principalID,
			AuthorizedStateNamespace:         stateNamespace,
			AuthorizedPrincipalBindingSHA256: binding,
			CurrentAuthorizationGeneration:   3,
			MinimumAnchorTrustSequence:       chain.Trust.Sequence,
			MinimumStateSequence:             1,
			TrustRaw:                         chain.TrustRaw,
			TrustPin:                         chain.TrustPin,
		},
	)
	if err != nil {
		return result, err
	}
	store := &exactLedgerFixtureStore{policy: policy, now: now, state: before}
	engine, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		return result, err
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: principalID},
	)
	if err != nil {
		return result, err
	}
	outcome, err := engine.Execute(
		context.Background(),
		call,
		requestRaw,
		func(
			_ context.Context,
			_ finalityanchorexactledgerv2.StateV2,
			factoryRequest []byte,
			signing finalityanchorexactledgerv2.SigningContextV2,
		) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
			if !bytes.Equal(factoryRequest, requestRaw) {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("fixture request drift")
			}
			started, startErr := signing.StartedAtV2()
			if startErr != nil {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, startErr
			}
			signed := receipt
			signed.CompletedAt = started.UTC().Truncate(time.Microsecond).Format(exactLedgerFixtureTimeFormat)
			receiptRaw, signErr := chain.SignExactResultReceipt(signed)
			if signErr != nil {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, signErr
			}
			return finalityanchorexactledgerv2.NewResultMaterialV2(
				finalityanchorexactledgerv2.ResultMaterialFieldsV2{
					CanonicalRequestRaw:  requestRaw,
					CanonicalResponseRaw: responseRaw,
					SignedReceiptRaw:     receiptRaw,
					ArtifactRaw:          chain.PrepareRaw,
					BeforeCheckpointRaw:  chain.CurrentCheckpointRaw,
				},
			)
		},
	)
	if err != nil {
		return result, err
	}
	record, err := outcome.RecordV2()
	if err != nil {
		return result, err
	}
	if store.recordSHA == "" || store.nextSHA == "" {
		return result, errors.New("fixture publication missing")
	}
	beforeRaw, err := before.CanonicalCopyV2()
	if err != nil {
		return result, err
	}
	beforeSHA, err := before.SHA256V2()
	if err != nil {
		return result, err
	}
	afterRaw, err := store.next.CanonicalCopyV2()
	if err != nil {
		return result, err
	}
	return ExactLedgerPrepareRecord{
		Record:              record,
		CanonicalRequestRaw: append([]byte(nil), requestRaw...),
		BeforeStateRaw:      beforeRaw,
		BeforeStateSHA256:   beforeSHA,
		AfterStateRaw:       afterRaw,
		AfterStateSHA256:    store.nextSHA,
		PrincipalBinding:    binding,
	}, nil
}

type exactLedgerFixtureStore struct {
	policy    finalityanchorexactledgerv2.ProtectedVerificationV2
	now       time.Time
	state     finalityanchorexactledgerv2.StateV2
	next      finalityanchorexactledgerv2.StateV2
	nextSHA   string
	recordSHA string
}

func (store *exactLedgerFixtureStore) WithLinearizableKeyTransaction(
	ctx context.Context,
	_ finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	if store == nil || ctx == nil || fn == nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	return fn(&exactLedgerFixtureTransaction{store: store})
}

type exactLedgerFixtureTransaction struct {
	store    *exactLedgerFixtureStore
	reserved bool
}

func (tx *exactLedgerFixtureTransaction) LoadProtectedVerificationForShare(
	context.Context,
	finalityanchorexactledgerv2.AuthenticatedCallV2,
) (finalityanchorexactledgerv2.ProtectedVerificationV2, error) {
	return tx.store.policy, nil
}

func (tx *exactLedgerFixtureTransaction) ProtectedNow(context.Context) (time.Time, error) {
	return tx.store.now, nil
}

func (*exactLedgerFixtureTransaction) LookupSlot(
	context.Context,
	finalityanchorexactledgerv2.KeyV2,
) (finalityanchorexactledgerv2.SlotV2, error) {
	return finalityanchorexactledgerv2.MissingSlotV2(), nil
}

func (tx *exactLedgerFixtureTransaction) ReserveMissingKey(
	context.Context,
	finalityanchorexactledgerv2.KeyV2,
) error {
	if tx.reserved {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	tx.reserved = true
	return nil
}

func (tx *exactLedgerFixtureTransaction) LoadStateForUpdate(
	context.Context,
	string,
) (finalityanchorexactledgerv2.StateV2, error) {
	return tx.store.state, nil
}

func (*exactLedgerFixtureTransaction) AssertStateVersionAncestor(
	context.Context,
	finalityanchorexactledgerv2.StateV2,
	finalityanchorexactledgerv2.StateV2,
) error {
	return finalityanchorexactledgerv2.ErrStoreInvariant
}

func (tx *exactLedgerFixtureTransaction) Publish(
	_ context.Context,
	_ finalityanchorexactledgerv2.StateV2,
	next finalityanchorexactledgerv2.StateV2,
	record finalityanchorexactledgerv2.RecordV2,
	_ finalityanchorexactledgerv2.TransitionV2,
) error {
	if !tx.reserved || tx.store.recordSHA != "" {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	recordSHA, err := record.SHA256V2()
	if err != nil {
		return err
	}
	nextSHA, err := next.SHA256V2()
	if err != nil {
		return err
	}
	tx.store.next = next
	tx.store.nextSHA = nextSHA
	tx.store.recordSHA = recordSHA
	return nil
}

func exactLedgerFixtureDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
