// Command golden_roundtrip is an isolated Go -> PostgreSQL -> Go test helper.
// It generates real threshold-signed candidate bytes and later verifies the
// exact bytes exported by the SQL ledger. It grants no production authority.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const (
	stateNamespace = "floor.golden"
	transition     = "commit-bundle"
	timeFormat     = "2006-01-02T15:04:05.000000Z"
)

var zeroDigest = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))

type fixtureRow struct {
	Name             string
	AdmissionNow     time.Time
	RequestRaw       []byte
	EvidenceRaw      []byte
	ArtifactRaw      []byte
	ResponseRaw      []byte
	ReceiptRaw       []byte
	QueryRaw         []byte
	TrustRaw         []byte
	BeforeCheckpoint []byte
	BeforePrepare    []byte
}

type replyRow struct {
	Name         string
	Phase        string
	HTTPStatus   int
	Outcome      string
	ResponseRaw  []byte
	ResponseHash string
	ReceiptRaw   []byte
	ReceiptHash  string
}

type storedRow struct {
	Name                       string
	RequestRaw                 []byte
	EvidenceRaw                []byte
	ArtifactRaw                []byte
	ResponseRaw                []byte
	ReceiptRaw                 []byte
	TrustRaw                   []byte
	BeforeCheckpoint           []byte
	BeforePrepare              []byte
	OriginalAuthorization      uint64
	OriginalPolicyGeneration   uint64
	MinimumTrustSequence       uint64
	BeforeStateSequence        uint64
	AfterStateSequence         uint64
	BeforeCheckpointSHA256     string
	BeforePendingPrepareSHA256 string
	BeforePendingStateSHA256   string
	BeforePendingOperation     string
	AfterCheckpointSHA256      string
	AfterPendingPrepareSHA256  string
	AfterPendingStateSHA256    string
	AfterPendingOperation      string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "golden round-trip failed: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 2 && args[0] == "generate" {
		rows, err := buildFixtures(time.Now().UTC().Truncate(time.Microsecond))
		if err != nil {
			return err
		}
		if err := writeFixtureRows(args[1], rows); err != nil {
			return err
		}
		fmt.Println("FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_GO_GOLDEN_GENERATED|1")
		return nil
	}
	if len(args) == 4 && args[0] == "verify" {
		fixtures, err := readFixtureRows(args[1])
		if err != nil {
			return err
		}
		replies, err := readReplyRows(args[2])
		if err != nil {
			return err
		}
		stored, err := readStoredRows(args[3])
		if err != nil {
			return err
		}
		if err := verifyRoundTrip(fixtures, replies, stored); err != nil {
			return err
		}
		fmt.Println("FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_GO_SQL_GO_GOLDEN_OK|1")
		return nil
	}
	return errors.New("usage: golden_roundtrip generate INPUT.tsv | verify INPUT.tsv REPLIES.tsv STORED.tsv")
}

func buildFixtures(now time.Time) ([]fixtureRow, error) {
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(
		now, uint64(math.MaxInt64-1), uint64(math.MaxInt64),
	)
	if err != nil {
		return nil, fmt.Errorf("build real anchor chain: %w", err)
	}
	principalBinding := digest([]byte("opaque-golden-principal-binding"))
	pendingState := digest([]byte("canonical-golden-pending-state"))
	currentDigest := digest(chain.CurrentCheckpointRaw)
	prepareDigest := digest(chain.PrepareRaw)
	nextDigest := digest(chain.NextCheckpointRaw)

	prepareEvidence := finalityanchorexactresultv2.PrepareEvidenceV2{
		Schema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		CurrentEpoch:         chain.Prepare.CurrentEpoch,
		CurrentFloorSHA256:   chain.Prepare.CurrentFloorSHA256,
		NextEpoch:            chain.Prepare.NextEpoch,
		NextFloorSHA256:      chain.Prepare.NextFloorSHA256,
		HandoffReceiptSHA256: chain.Prepare.HandoffReceiptSHA256,
		PendingStateSHA256:   pendingState,
		TransitionOperation:  chain.Prepare.Operation,
	}
	prepareEvidenceRaw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(prepareEvidence)
	if err != nil {
		return nil, fmt.Errorf("canonical Prepare evidence: %w", err)
	}
	prepareRequest := finalityanchorexactresultv2.RequestV2{
		Schema:                       finalityanchorexactresultv2.RequestSchemaV2,
		RequestID:                    "request.golden.prepare",
		IdempotencyKey:               "idem.golden.prepare",
		Operation:                    finalityanchorexactresultv2.OperationPrepare,
		StateNamespace:               stateNamespace,
		PrincipalBindingSHA256:       principalBinding,
		ExpectedStateSequence:        1,
		ExpectedCheckpointSHA256:     currentDigest,
		ExpectedPendingPrepareSHA256: zeroDigest,
		EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256:               digest(prepareEvidenceRaw),
		Evidence:                     prepareEvidenceRaw,
	}
	prepareRequestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(prepareRequest)
	if err != nil {
		return nil, fmt.Errorf("canonical Prepare request: %w", err)
	}
	prepareRequestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(prepareRequestRaw)
	if err != nil {
		return nil, err
	}
	prepareResponse := finalityanchorexactresultv2.ResponseV2{
		Schema:                  finalityanchorexactresultv2.ResponseSchemaV2,
		RequestID:               prepareRequest.RequestID,
		IdempotencyKey:          prepareRequest.IdempotencyKey,
		Operation:               prepareRequest.Operation,
		MutationRequestSHA256:   prepareRequestDigest,
		Status:                  finalityanchorexactresultv2.StatusOK,
		ArtifactType:            finalityflooranchor.PrepareSchemaV1,
		ArtifactSHA256:          prepareDigest,
		ArtifactBase64:          base64.RawURLEncoding.EncodeToString(chain.PrepareRaw),
		WitnessStateSequence:    2,
		CurrentCheckpointSHA256: currentDigest,
		PendingPrepareSHA256:    prepareDigest,
	}
	prepareResponseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(prepareResponse)
	if err != nil {
		return nil, fmt.Errorf("canonical Prepare response: %w", err)
	}
	prepareReceiptRaw, err := chain.SignExactResultReceipt(finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                           finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion:        finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:                     chain.Trust.WitnessSetID,
		AnchorTrustStoreSHA256:           chain.TrustPin,
		AnchorTrustSequence:              chain.Trust.Sequence,
		StateNamespace:                   stateNamespace,
		PrincipalBindingSHA256:           principalBinding,
		AuthorizationGeneration:          uint64(math.MaxInt64),
		RequestID:                        prepareRequest.RequestID,
		IdempotencyKey:                   prepareRequest.IdempotencyKey,
		MutationOperation:                prepareRequest.Operation,
		TransitionOperation:              transition,
		MutationRequestSHA256:            prepareRequestDigest,
		RequestEvidenceSchema:            prepareRequest.EvidenceSchema,
		RequestEvidenceSHA256:            prepareRequest.EvidenceSHA256,
		ArtifactType:                     prepareResponse.ArtifactType,
		ArtifactSHA256:                   prepareDigest,
		BeforeStateSequence:              1,
		AfterStateSequence:               2,
		BeforeCurrentCheckpointSHA256:    currentDigest,
		BeforePendingPrepareSHA256:       zeroDigest,
		BeforePendingStateSHA256:         zeroDigest,
		BeforePendingTransitionOperation: "",
		AfterCurrentCheckpointSHA256:     currentDigest,
		AfterPendingPrepareSHA256:        prepareDigest,
		AfterPendingStateSHA256:          pendingState,
		AfterPendingTransitionOperation:  transition,
		CompletedAt:                      now.Add(-20 * time.Second).Format(timeFormat),
	})
	if err != nil {
		return nil, fmt.Errorf("sign Prepare result receipt: %w", err)
	}
	prepareQueryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(prepareRequestRaw)
	if err != nil {
		return nil, err
	}

	finalizeEvidence := finalityanchorexactresultv2.FinalizeEvidenceV2{
		Schema:                finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
		ExpectedPrepareSHA256: prepareDigest,
		PendingStateSHA256:    pendingState,
		NextEpoch:             chain.NextCheckpoint.Epoch,
		NextFloorSHA256:       chain.NextCheckpoint.FloorSHA256,
	}
	finalizeEvidenceRaw, err := finalityanchorexactresultv2.CanonicalFinalizeEvidenceV2(finalizeEvidence)
	if err != nil {
		return nil, fmt.Errorf("canonical Finalize evidence: %w", err)
	}
	finalizeRequest := finalityanchorexactresultv2.RequestV2{
		Schema:                       finalityanchorexactresultv2.RequestSchemaV2,
		RequestID:                    "request.golden.finalize",
		IdempotencyKey:               "idem.golden.finalize",
		Operation:                    finalityanchorexactresultv2.OperationFinalize,
		StateNamespace:               stateNamespace,
		PrincipalBindingSHA256:       principalBinding,
		ExpectedStateSequence:        2,
		ExpectedCheckpointSHA256:     currentDigest,
		ExpectedPendingPrepareSHA256: prepareDigest,
		EvidenceSchema:               finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
		EvidenceSHA256:               digest(finalizeEvidenceRaw),
		Evidence:                     finalizeEvidenceRaw,
	}
	finalizeRequestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(finalizeRequest)
	if err != nil {
		return nil, fmt.Errorf("canonical Finalize request: %w", err)
	}
	finalizeRequestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(finalizeRequestRaw)
	if err != nil {
		return nil, err
	}
	finalizeResponse := finalityanchorexactresultv2.ResponseV2{
		Schema:                  finalityanchorexactresultv2.ResponseSchemaV2,
		RequestID:               finalizeRequest.RequestID,
		IdempotencyKey:          finalizeRequest.IdempotencyKey,
		Operation:               finalizeRequest.Operation,
		MutationRequestSHA256:   finalizeRequestDigest,
		Status:                  finalityanchorexactresultv2.StatusOK,
		ArtifactType:            finalityflooranchor.CheckpointSchemaV1,
		ArtifactSHA256:          nextDigest,
		ArtifactBase64:          base64.RawURLEncoding.EncodeToString(chain.NextCheckpointRaw),
		WitnessStateSequence:    3,
		CurrentCheckpointSHA256: nextDigest,
		PendingPrepareSHA256:    zeroDigest,
	}
	finalizeResponseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(finalizeResponse)
	if err != nil {
		return nil, fmt.Errorf("canonical Finalize response: %w", err)
	}
	finalizeReceiptRaw, err := chain.SignExactResultReceipt(finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                           finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion:        finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:                     chain.Trust.WitnessSetID,
		AnchorTrustStoreSHA256:           chain.TrustPin,
		AnchorTrustSequence:              chain.Trust.Sequence,
		StateNamespace:                   stateNamespace,
		PrincipalBindingSHA256:           principalBinding,
		AuthorizationGeneration:          uint64(math.MaxInt64),
		RequestID:                        finalizeRequest.RequestID,
		IdempotencyKey:                   finalizeRequest.IdempotencyKey,
		MutationOperation:                finalizeRequest.Operation,
		TransitionOperation:              transition,
		MutationRequestSHA256:            finalizeRequestDigest,
		RequestEvidenceSchema:            finalizeRequest.EvidenceSchema,
		RequestEvidenceSHA256:            finalizeRequest.EvidenceSHA256,
		ArtifactType:                     finalizeResponse.ArtifactType,
		ArtifactSHA256:                   nextDigest,
		BeforeStateSequence:              2,
		AfterStateSequence:               3,
		BeforeCurrentCheckpointSHA256:    currentDigest,
		BeforePendingPrepareSHA256:       prepareDigest,
		BeforePendingStateSHA256:         pendingState,
		BeforePendingTransitionOperation: transition,
		AfterCurrentCheckpointSHA256:     nextDigest,
		AfterPendingPrepareSHA256:        zeroDigest,
		AfterPendingStateSHA256:          zeroDigest,
		AfterPendingTransitionOperation:  "",
		CompletedAt:                      now.Add(-5 * time.Second).Format(timeFormat),
	})
	if err != nil {
		return nil, fmt.Errorf("sign Finalize result receipt: %w", err)
	}
	finalizeQueryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(finalizeRequestRaw)
	if err != nil {
		return nil, err
	}

	rows := []fixtureRow{
		{
			Name: "prepare", AdmissionNow: now, RequestRaw: prepareRequestRaw,
			EvidenceRaw: prepareEvidenceRaw, ArtifactRaw: chain.PrepareRaw,
			ResponseRaw: prepareResponseRaw, ReceiptRaw: prepareReceiptRaw,
			QueryRaw: prepareQueryRaw, TrustRaw: chain.TrustRaw,
			BeforeCheckpoint: chain.CurrentCheckpointRaw,
		},
		{
			Name: "finalize", AdmissionNow: now, RequestRaw: finalizeRequestRaw,
			EvidenceRaw: finalizeEvidenceRaw, ArtifactRaw: chain.NextCheckpointRaw,
			ResponseRaw: finalizeResponseRaw, ReceiptRaw: finalizeReceiptRaw,
			QueryRaw: finalizeQueryRaw, TrustRaw: chain.TrustRaw,
			BeforeCheckpoint: chain.CurrentCheckpointRaw, BeforePrepare: chain.PrepareRaw,
		},
	}
	if err := verifyGeneratedFixtures(rows); err != nil {
		return nil, err
	}
	if err := verifyAboveBigintBoundaries(prepareEvidence, prepareReceiptRaw); err != nil {
		return nil, err
	}
	return rows, nil
}

func verifyGeneratedFixtures(rows []fixtureRow) error {
	for _, row := range rows {
		if _, err := finalityanchorexactresultv2.VerifyResultQueryAgainstCanonicalRequest(row.RequestRaw, row.QueryRaw); err != nil {
			return fmt.Errorf("%s six-field Query binding: %w", row.Name, err)
		}
		if err := verifySignedResult(row, row.ResponseRaw, row.ReceiptRaw, row.AdmissionNow); err != nil {
			return fmt.Errorf("pre-SQL %s verification: %w", row.Name, err)
		}
	}
	return nil
}

func verifyAboveBigintBoundaries(validEvidence finalityanchorexactresultv2.PrepareEvidenceV2, validReceiptRaw []byte) error {
	tooLarge := uint64(math.MaxInt64) + 1
	invalidEvidence := validEvidence
	invalidEvidence.CurrentEpoch = uint64(math.MaxInt64)
	invalidEvidence.NextEpoch = tooLarge
	if _, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(invalidEvidence); err == nil {
		return errors.New("Prepare evidence accepted an epoch above signed bigint range")
	}
	receipt, err := finalityanchorsignedresultv2.ParseCanonicalSignedResultReceiptV2(validReceiptRaw)
	if err != nil {
		return err
	}
	receipt.AuthorizationGeneration = tooLarge
	receipt.Signatures = nil
	if _, err := finalityanchorsignedresultv2.SigningPreimageV2(receipt); err == nil {
		return errors.New("signed receipt accepted an authorization generation above signed bigint range")
	}
	return nil
}

func verifyRoundTrip(fixtures []fixtureRow, replies []replyRow, stored []storedRow) error {
	if len(fixtures) != 2 || len(replies) != 4 || len(stored) != 2 {
		return fmt.Errorf("unexpected golden cardinality: fixtures=%d replies=%d stored=%d", len(fixtures), len(replies), len(stored))
	}
	postSQLAdmissionNow := time.Now().UTC().Truncate(time.Microsecond)
	fixtureByName := make(map[string]fixtureRow, len(fixtures))
	for _, fixture := range fixtures {
		fixtureByName[fixture.Name] = fixture
	}
	replyByKey := make(map[string]replyRow, len(replies))
	for _, reply := range replies {
		replyByKey[reply.Name+"/"+reply.Phase] = reply
	}
	storedByName := make(map[string]storedRow, len(stored))
	for _, value := range stored {
		storedByName[value.Name] = value
	}
	for _, name := range []string{"prepare", "finalize"} {
		fixture, ok := fixtureByName[name]
		if !ok {
			return fmt.Errorf("missing %s fixture", name)
		}
		for _, phase := range []string{"commit", "resolve"} {
			reply, ok := replyByKey[name+"/"+phase]
			if !ok {
				return fmt.Errorf("missing %s %s reply", name, phase)
			}
			expectedOutcome := "COMPLETED"
			if phase == "resolve" {
				expectedOutcome = "EXACT_REPLAY"
			}
			if reply.HTTPStatus != 200 || reply.Outcome != expectedOutcome ||
				!bytes.Equal(reply.ResponseRaw, fixture.ResponseRaw) || !bytes.Equal(reply.ReceiptRaw, fixture.ReceiptRaw) ||
				reply.ResponseHash != digest(fixture.ResponseRaw) || reply.ReceiptHash != digest(fixture.ReceiptRaw) {
				return fmt.Errorf("%s %s reply is not byte-exact", name, phase)
			}
			if err := verifySignedResult(fixture, reply.ResponseRaw, reply.ReceiptRaw, postSQLAdmissionNow); err != nil {
				return fmt.Errorf("post-SQL %s %s verification: %w", name, phase, err)
			}
		}
		persisted, ok := storedByName[name]
		if !ok {
			return fmt.Errorf("missing %s stored row", name)
		}
		if err := verifyStoredBytes(fixture, persisted, postSQLAdmissionNow); err != nil {
			return fmt.Errorf("%s stored row: %w", name, err)
		}
	}
	return nil
}

func verifySignedResult(fixture fixtureRow, responseRaw, receiptRaw []byte, admissionNow time.Time) error {
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(fixture.RequestRaw)
	if err != nil {
		return err
	}
	query, err := finalityanchorexactresultv2.VerifyResultQueryAgainstCanonicalRequest(fixture.RequestRaw, fixture.QueryRaw)
	if err != nil {
		return err
	}
	var queryFields map[string]json.RawMessage
	if err := json.Unmarshal(fixture.QueryRaw, &queryFields); err != nil || len(queryFields) != 6 ||
		query.StateNamespace != request.StateNamespace || query.PrincipalBindingSHA256 != request.PrincipalBindingSHA256 ||
		query.Operation != request.Operation || query.IdempotencyKey != request.IdempotencyKey {
		return errors.New("Query is not the exact six-field request-derived identity")
	}
	receipt, err := finalityanchorsignedresultv2.ParseCanonicalSignedResultReceiptV2(receiptRaw)
	if err != nil {
		return err
	}
	trust, err := finalityflooranchor.ParseCanonicalTrustV1(fixture.TrustRaw)
	if err != nil {
		return err
	}
	audience := finalityanchorsignedresultv2.AudienceV2{
		StateNamespace:                request.StateNamespace,
		PrincipalBindingSHA256:        request.PrincipalBindingSHA256,
		AuthorizationGeneration:       uint64(math.MaxInt64),
		MinimumAnchorTrustSequence:    uint64(math.MaxInt64),
		BeforeStateSequence:           request.ExpectedStateSequence,
		BeforeCurrentCheckpointSHA256: request.ExpectedCheckpointSHA256,
		BeforePendingPrepareSHA256:    request.ExpectedPendingPrepareSHA256,
	}
	if trust.Sequence != uint64(math.MaxInt64) || receipt.AnchorTrustSequence != uint64(math.MaxInt64) ||
		receipt.AuthorizationGeneration != uint64(math.MaxInt64) {
		return errors.New("authentic MaxInt64 Trust/authorization boundary is missing")
	}
	switch fixture.Name {
	case "prepare":
		evidence, parseErr := finalityanchorexactresultv2.ParseCanonicalPrepareEvidenceV2(fixture.EvidenceRaw)
		audience.BeforePendingStateSHA256 = zeroDigest
		audience.BeforePendingTransitionOperation = ""
		audience.AfterPendingStateSHA256 = evidence.PendingStateSHA256
		audience.AfterPendingTransitionOperation = evidence.TransitionOperation
		audience.TransitionOperation = evidence.TransitionOperation
		if parseErr != nil || evidence.NextEpoch != uint64(math.MaxInt64) || evidence.PendingStateSHA256 != receipt.AfterPendingStateSHA256 ||
			receipt.AfterPendingPrepareSHA256 != digest(fixture.ArtifactRaw) || receipt.AfterPendingTransitionOperation != transition {
			return errors.New("Prepare MaxInt64/pending tuple binding is invalid")
		}
		artifact, parseErr := finalityflooranchor.ParseCanonicalPrepareV1(fixture.ArtifactRaw)
		if parseErr != nil || artifact.NextEpoch != uint64(math.MaxInt64) {
			return errors.New("authentic Prepare artifact does not carry MaxInt64 NextEpoch")
		}
		if _, err = finalityanchorsignedresultv2.VerifyPrepareExactResultV2(
			fixture.TrustRaw, fixture.BeforeCheckpoint, fixture.RequestRaw, responseRaw, receiptRaw,
			digest(fixture.TrustRaw), audience, admissionNow,
		); err != nil {
			return err
		}
		_, err = finalityanchorsignedresultv2.VerifyPrepareExactResultAtAdmissionV2(
			fixture.TrustRaw, fixture.BeforeCheckpoint, fixture.RequestRaw, responseRaw, receiptRaw,
			digest(fixture.TrustRaw), audience, admissionNow,
		)
		return err
	case "finalize":
		artifact, parseErr := finalityflooranchor.ParseCanonicalCheckpointV1(fixture.ArtifactRaw)
		evidence, evidenceErr := finalityanchorexactresultv2.ParseCanonicalFinalizeEvidenceV2(fixture.EvidenceRaw)
		prepare, prepareErr := finalityflooranchor.ParseCanonicalPrepareV1(fixture.BeforePrepare)
		audience.BeforePendingStateSHA256 = evidence.PendingStateSHA256
		audience.BeforePendingTransitionOperation = prepare.Operation
		audience.AfterPendingStateSHA256 = zeroDigest
		audience.AfterPendingTransitionOperation = ""
		audience.TransitionOperation = prepare.Operation
		if parseErr != nil || evidenceErr != nil || prepareErr != nil || artifact.Epoch != uint64(math.MaxInt64) ||
			receipt.BeforePendingPrepareSHA256 != digest(fixture.BeforePrepare) ||
			receipt.BeforePendingStateSHA256 == zeroDigest || receipt.BeforePendingTransitionOperation != transition ||
			receipt.AfterPendingPrepareSHA256 != zeroDigest || receipt.AfterPendingStateSHA256 != zeroDigest ||
			receipt.AfterPendingTransitionOperation != "" {
			return errors.New("Finalize MaxInt64/pending tuple binding is invalid")
		}
		if _, err = finalityanchorsignedresultv2.VerifyFinalizeExactResultV2(
			fixture.TrustRaw, fixture.BeforeCheckpoint, fixture.BeforePrepare, fixture.RequestRaw, responseRaw, receiptRaw,
			digest(fixture.TrustRaw), audience, admissionNow,
		); err != nil {
			return err
		}
		_, err = finalityanchorsignedresultv2.VerifyFinalizeExactResultAtAdmissionV2(
			fixture.TrustRaw, fixture.BeforeCheckpoint, fixture.BeforePrepare, fixture.RequestRaw, responseRaw, receiptRaw,
			digest(fixture.TrustRaw), audience, admissionNow,
		)
		return err
	default:
		return errors.New("unknown fixture operation")
	}
}

func verifyStoredBytes(fixture fixtureRow, stored storedRow, admissionNow time.Time) error {
	if !bytes.Equal(stored.RequestRaw, fixture.RequestRaw) || !bytes.Equal(stored.EvidenceRaw, fixture.EvidenceRaw) ||
		!bytes.Equal(stored.ArtifactRaw, fixture.ArtifactRaw) || !bytes.Equal(stored.ResponseRaw, fixture.ResponseRaw) ||
		!bytes.Equal(stored.ReceiptRaw, fixture.ReceiptRaw) || !bytes.Equal(stored.TrustRaw, fixture.TrustRaw) ||
		!bytes.Equal(stored.BeforeCheckpoint, fixture.BeforeCheckpoint) || !bytes.Equal(stored.BeforePrepare, fixture.BeforePrepare) {
		return errors.New("one or more persisted raw byte fields changed")
	}
	if stored.OriginalAuthorization != uint64(math.MaxInt64) || stored.OriginalPolicyGeneration != uint64(math.MaxInt64) ||
		stored.MinimumTrustSequence != uint64(math.MaxInt64) {
		return errors.New("persisted MaxInt64 policy counters changed")
	}
	receipt, err := finalityanchorsignedresultv2.ParseCanonicalSignedResultReceiptV2(fixture.ReceiptRaw)
	if err != nil {
		return err
	}
	if stored.BeforeStateSequence != receipt.BeforeStateSequence || stored.AfterStateSequence != receipt.AfterStateSequence ||
		stored.BeforeCheckpointSHA256 != receipt.BeforeCurrentCheckpointSHA256 ||
		stored.BeforePendingPrepareSHA256 != receipt.BeforePendingPrepareSHA256 ||
		stored.BeforePendingStateSHA256 != receipt.BeforePendingStateSHA256 ||
		stored.BeforePendingOperation != receipt.BeforePendingTransitionOperation ||
		stored.AfterCheckpointSHA256 != receipt.AfterCurrentCheckpointSHA256 ||
		stored.AfterPendingPrepareSHA256 != receipt.AfterPendingPrepareSHA256 ||
		stored.AfterPendingStateSHA256 != receipt.AfterPendingStateSHA256 ||
		stored.AfterPendingOperation != receipt.AfterPendingTransitionOperation {
		return errors.New("persisted before/after state tuple changed")
	}
	return verifySignedResult(fixture, stored.ResponseRaw, stored.ReceiptRaw, admissionNow)
}

func writeFixtureRows(path string, rows []fixtureRow) error {
	// The disposable golden is passed from the non-root Go generator to the
	// PostgreSQL helper (a different container UID) on one private bind mount.
	// It contains only deterministic test fixtures, never production secrets.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	writer := csv.NewWriter(file)
	writer.Comma = '\t'
	header := []string{"fixture_name", "admission_now", "request_b64", "evidence_b64", "artifact_b64", "response_b64", "receipt_b64", "query_b64", "trust_b64", "before_checkpoint_b64", "before_prepare_b64"}
	if err = writer.Write(header); err == nil {
		for _, row := range rows {
			err = writer.Write([]string{
				row.Name, row.AdmissionNow.Format(timeFormat), encode(row.RequestRaw), encode(row.EvidenceRaw),
				encode(row.ArtifactRaw), encode(row.ResponseRaw), encode(row.ReceiptRaw), encode(row.QueryRaw),
				encode(row.TrustRaw), encode(row.BeforeCheckpoint), encode(row.BeforePrepare),
			})
			if err != nil {
				break
			}
		}
	}
	writer.Flush()
	if err == nil {
		err = writer.Error()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}

func readFixtureRows(path string) ([]fixtureRow, error) {
	records, err := readTSV(path, 11)
	if err != nil {
		return nil, err
	}
	rows := make([]fixtureRow, 0, len(records))
	for _, record := range records {
		admission, parseErr := time.Parse(timeFormat, record[1])
		if parseErr != nil {
			return nil, parseErr
		}
		decoded, decodeErr := decodeColumns(record[2:]...)
		if decodeErr != nil {
			return nil, decodeErr
		}
		rows = append(rows, fixtureRow{
			Name: record[0], AdmissionNow: admission, RequestRaw: decoded[0], EvidenceRaw: decoded[1],
			ArtifactRaw: decoded[2], ResponseRaw: decoded[3], ReceiptRaw: decoded[4], QueryRaw: decoded[5],
			TrustRaw: decoded[6], BeforeCheckpoint: decoded[7], BeforePrepare: decoded[8],
		})
	}
	return rows, nil
}

func readReplyRows(path string) ([]replyRow, error) {
	records, err := readTSV(path, 8)
	if err != nil {
		return nil, err
	}
	rows := make([]replyRow, 0, len(records))
	for _, record := range records {
		status, parseErr := strconv.Atoi(record[2])
		decoded, decodeErr := decodeColumns(record[4], record[6])
		if parseErr != nil || decodeErr != nil {
			return nil, errors.Join(parseErr, decodeErr)
		}
		rows = append(rows, replyRow{
			Name: record[0], Phase: record[1], HTTPStatus: status, Outcome: record[3],
			ResponseRaw: decoded[0], ResponseHash: record[5], ReceiptRaw: decoded[1], ReceiptHash: record[7],
		})
	}
	return rows, nil
}

func readStoredRows(path string) ([]storedRow, error) {
	records, err := readTSV(path, 22)
	if err != nil {
		return nil, err
	}
	rows := make([]storedRow, 0, len(records))
	for _, record := range records {
		decoded, decodeErr := decodeColumns(record[1:9]...)
		if decodeErr != nil {
			return nil, decodeErr
		}
		counters := make([]uint64, 0, 5)
		for _, raw := range record[9:14] {
			value, parseErr := strconv.ParseUint(raw, 10, 64)
			if parseErr != nil {
				return nil, parseErr
			}
			counters = append(counters, value)
		}
		rows = append(rows, storedRow{
			Name: record[0], RequestRaw: decoded[0], EvidenceRaw: decoded[1], ArtifactRaw: decoded[2],
			ResponseRaw: decoded[3], ReceiptRaw: decoded[4], TrustRaw: decoded[5], BeforeCheckpoint: decoded[6],
			BeforePrepare: decoded[7], OriginalAuthorization: counters[0], OriginalPolicyGeneration: counters[1],
			MinimumTrustSequence: counters[2], BeforeStateSequence: counters[3], AfterStateSequence: counters[4],
			BeforeCheckpointSHA256: record[14], BeforePendingPrepareSHA256: record[15],
			BeforePendingStateSHA256: record[16], BeforePendingOperation: record[17],
			AfterCheckpointSHA256: record[18], AfterPendingPrepareSHA256: record[19],
			AfterPendingStateSHA256: record[20], AfterPendingOperation: record[21],
		})
	}
	return rows, nil
}

func readTSV(path string, columns int) ([][]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader := csv.NewReader(io.LimitReader(file, 4<<20))
	reader.Comma = '\t'
	reader.FieldsPerRecord = columns
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(records) < 2 {
		return nil, errors.New("TSV has no data rows")
	}
	return records[1:], nil
}

func decodeColumns(values ...string) ([][]byte, error) {
	decoded := make([][]byte, len(values))
	for index, value := range values {
		raw, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("decode column %d: %w", index, err)
		}
		decoded[index] = raw
	}
	return decoded, nil
}

func encode(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }
func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
