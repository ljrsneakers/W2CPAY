package finalityanchorexactresultv2

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

const goldenRequestV2 = `{"schema":"w2cpay.finality-anchor-mutation-request.v2","request_id":"operation.example.prepare","idempotency_key":"idem.example.prepare","operation":"prepare","state_namespace":"floor.primary","principal_binding_sha256":"9a99d30dd51cf817405c98a60691ebd7c345a59bb6dd5f42a09bb4c3924c09c1","expected_state_sequence":41,"expected_checkpoint_sha256":"8f160d5be8f57960dfe3c2535d024b5e8488dab7d15fe6178d8710b5af089534","expected_pending_prepare_sha256":"0000000000000000000000000000000000000000000000000000000000000000","evidence_schema":"w2cpay.finality-anchor-prepare-evidence.v2","evidence_sha256":"994901eebaa587b54131be452a2fa26179a767f85721075d8402eb38e2a8a7ee","evidence":{"schema":"w2cpay.finality-anchor-prepare-evidence.v2","current_epoch":41,"current_floor_sha256":"ed61c3842acef827d40695b8396301837aa22c23959cdfc82028db5ad07e1f03","next_epoch":42,"next_floor_sha256":"eff41b94de68109676cc2fe0505bdf2eed04d4763a7958ed4b09afb6fc76ea0b","handoff_receipt_sha256":"249215fed826e1cff9368c2c7490760a16f7bd49f875d39a9f23eaf1505d076d","pending_state_sha256":"959e36fdfdd701a6b3fdf6fa6557726db3f0b1fd3ce7fa7e82fab1a5034e4865","transition_operation":"commit-bundle"}}`
const goldenRequestDigestV2 = "dfd866ec166d0f1715ba2ed52d0a0f057cfa0f6494f4601f4bdf4f6c9ced896d"
const goldenResponseDigestV2 = "d65b20d47b4e49cb915366bcf0daabdcc365b790c83d44acf6300cf34fde14b7"
const goldenResultQueryV1 = `{"schema":"w2cpay.finality-anchor-result-query.v1","state_namespace":"floor.primary","principal_binding_sha256":"9a99d30dd51cf817405c98a60691ebd7c345a59bb6dd5f42a09bb4c3924c09c1","operation":"prepare","idempotency_key":"idem.example.prepare","mutation_request_sha256":"dfd866ec166d0f1715ba2ed52d0a0f057cfa0f6494f4601f4bdf4f6c9ced896d"}`

type exactFixtureV2 struct {
	request             RequestV2
	requestRaw          []byte
	response            ResponseV2
	responseRaw         []byte
	prepareRaw          []byte
	finalizeRequest     RequestV2
	finalizeRaw         []byte
	finalizeResponse    ResponseV2
	finalizeResponseRaw []byte
	checkpointRaw       []byte
}

func TestGoldenRequestResponseAndDomainDigestsV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	if string(fixture.requestRaw) != goldenRequestV2 {
		t.Fatalf("request ABI drift:\n%s", fixture.requestRaw)
	}
	requestDigest, err := MutationRequestSHA256(fixture.requestRaw)
	if err != nil || requestDigest != goldenRequestDigestV2 {
		t.Fatalf("request digest drift: %q %v", requestDigest, err)
	}
	responseDigest, err := MutationResponseSHA256(fixture.responseRaw)
	if err != nil || responseDigest != goldenResponseDigestV2 {
		t.Fatalf("response digest drift: %q %v", responseDigest, err)
	}
	parsed, err := VerifyResponseAgainstRequest(fixture.requestRaw, fixture.responseRaw)
	if err != nil || parsed.ArtifactSHA256 != ordinarySHA256V2(fixture.prepareRaw) {
		t.Fatalf("golden verify: %+v %v", parsed, err)
	}
	if raw, err := CanonicalRequestV2(fixture.request); err != nil || !bytes.Equal(raw, fixture.requestRaw) {
		t.Fatalf("request round trip: %q %v", raw, err)
	}
	if raw, err := CanonicalResponseV2(fixture.response); err != nil || !bytes.Equal(raw, fixture.responseRaw) {
		t.Fatalf("response round trip: %q %v", raw, err)
	}
}

func TestBuildQueryIsDerivedAndDeterministicV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	first, err := BuildResultQueryFromCanonicalRequest(fixture.requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != goldenResultQueryV1 {
		t.Fatalf("result query ABI drift:\n%s", first)
	}
	second, err := BuildResultQueryFromCanonicalRequest(append([]byte(nil), fixture.requestRaw...))
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("nondeterministic query: %q %q %v", first, second, err)
	}
	query, err := VerifyResultQueryAgainstCanonicalRequest(fixture.requestRaw, first)
	if err != nil || query.StateNamespace != fixture.request.StateNamespace ||
		query.PrincipalBindingSHA256 != fixture.request.PrincipalBindingSHA256 ||
		query.Operation != OperationPrepare || query.IdempotencyKey != fixture.request.IdempotencyKey ||
		query.MutationRequestSHA256 != goldenRequestDigestV2 {
		t.Fatalf("query binding: %+v %v", query, err)
	}
	if parsed, err := ParseCanonicalResultQueryV1(first); err != nil || parsed != query {
		t.Fatalf("query parse round trip: %+v %v", parsed, err)
	}
	responseAgain, err := CanonicalResponseV2(fixture.response)
	if err != nil || !bytes.Equal(responseAgain, fixture.responseRaw) {
		t.Fatalf("same result was not byte deterministic: %q %v", responseAgain, err)
	}
	firstDigest, firstErr := MutationResponseSHA256(fixture.responseRaw)
	secondDigest, secondErr := MutationResponseSHA256(responseAgain)
	if firstErr != nil || secondErr != nil || firstDigest != secondDigest {
		t.Fatalf("same result digest was not deterministic: %q %q %v %v", firstDigest, secondDigest, firstErr, secondErr)
	}
}

func TestFinalizeInputAndOutputDigestDomainsRemainDistinctV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	if fixture.finalizeRequest.EvidenceSHA256 == fixture.finalizeResponse.ArtifactSHA256 ||
		fixture.finalizeRequest.EvidenceSHA256 == fixture.finalizeResponse.CurrentCheckpointSHA256 {
		t.Fatal("fixture did not separate finalize input wrapper from output checkpoint")
	}
	if _, err := VerifyResponseAgainstRequest(fixture.finalizeRaw, fixture.finalizeResponseRaw); err != nil {
		t.Fatalf("distinct finalize input/output rejected: %v", err)
	}
	query, err := BuildResultQueryFromCanonicalRequest(fixture.finalizeRaw)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalResultQueryV1(query)
	requestDigest, _ := MutationRequestSHA256(fixture.finalizeRaw)
	if err != nil || parsed.MutationRequestSHA256 != requestDigest || parsed.MutationRequestSHA256 == fixture.finalizeRequest.EvidenceSHA256 {
		t.Fatalf("finalize query digest domain collapsed: %+v %v", parsed, err)
	}
}

func TestTypedEvidenceWhitelistAndArtifactSubstitutionV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	prepareEvidence, err := ParseCanonicalPrepareEvidenceV2(fixture.request.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := CanonicalPrepareEvidenceV2(prepareEvidence); err != nil || !bytes.Equal(raw, fixture.request.Evidence) {
		t.Fatalf("prepare evidence round trip: %q %v", raw, err)
	}
	missingPending := prepareEvidence
	missingPending.PendingStateSHA256 = zeroDigestV2
	if _, err := CanonicalPrepareEvidenceV2(missingPending); ClassOf(err) != FailureCanonical {
		t.Fatalf("Prepare evidence accepted zero pending state: %v", err)
	}
	finalizeEvidence, err := ParseCanonicalFinalizeEvidenceV2(fixture.finalizeRequest.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := CanonicalFinalizeEvidenceV2(finalizeEvidence); err != nil || !bytes.Equal(raw, fixture.finalizeRequest.Evidence) {
		t.Fatalf("finalize evidence round trip: %q %v", raw, err)
	}

	schemaSwap := fixture.request
	schemaSwap.EvidenceSchema = FinalizeEvidenceSchemaV2
	if _, err := CanonicalRequestV2(schemaSwap); ClassOf(err) != FailureCanonical {
		t.Fatalf("operation/evidence schema swap: %v", err)
	}
	finalizePendingSwap := fixture.finalizeRequest
	finalizePendingSwap.ExpectedPendingPrepareSHA256 = ordinarySHA256V2([]byte("other-prepare"))
	if _, err := CanonicalRequestV2(finalizePendingSwap); ClassOf(err) != FailureCanonical {
		t.Fatalf("finalize pending/evidence mismatch: %v", err)
	}

	prepare, err := finalityflooranchor.ParseCanonicalPrepareV1(fixture.prepareRaw)
	if err != nil {
		t.Fatal(err)
	}
	prepare.NextFloorSHA256 = ordinarySHA256V2([]byte("substituted-next-floor"))
	substitutedPrepare, err := finalityflooranchor.CanonicalPrepareV1(prepare)
	if err != nil {
		t.Fatal(err)
	}
	prepareResponse := fixture.response
	prepareResponse.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(substitutedPrepare)
	prepareResponse.ArtifactSHA256 = ordinarySHA256V2(substitutedPrepare)
	prepareResponse.PendingPrepareSHA256 = prepareResponse.ArtifactSHA256
	prepareResponseRaw := mustCanonicalResponseV2(t, prepareResponse)
	if _, err := VerifyResponseAgainstRequest(fixture.requestRaw, prepareResponseRaw); ClassOf(err) != FailureBinding {
		t.Fatalf("valid substituted Prepare accepted: %v", err)
	}

	checkpoint, err := finalityflooranchor.ParseCanonicalCheckpointV1(fixture.checkpointRaw)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint.FloorSHA256 = ordinarySHA256V2([]byte("substituted-final-floor"))
	substitutedCheckpoint, err := finalityflooranchor.CanonicalCheckpointV1(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	finalizeResponse := fixture.finalizeResponse
	finalizeResponse.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(substitutedCheckpoint)
	finalizeResponse.ArtifactSHA256 = ordinarySHA256V2(substitutedCheckpoint)
	finalizeResponse.CurrentCheckpointSHA256 = finalizeResponse.ArtifactSHA256
	finalizeResponseRaw := mustCanonicalResponseV2(t, finalizeResponse)
	if _, err := VerifyResponseAgainstRequest(fixture.finalizeRaw, finalizeResponseRaw); ClassOf(err) != FailureBinding {
		t.Fatalf("valid substituted Checkpoint accepted: %v", err)
	}
}

func TestPublicInputsAndRawEvidenceAreSnapshottedV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	request := fixture.request
	request.Evidence = append(json.RawMessage(nil), fixture.request.Evidence...)
	built := mustCanonicalRequestV2(t, request)
	for index := range request.Evidence {
		request.Evidence[index] = 'x'
	}
	if !bytes.Equal(built, fixture.requestRaw) {
		t.Fatal("built request aliases caller evidence")
	}

	input := append([]byte(nil), fixture.requestRaw...)
	parsed, err := ParseCanonicalRequestV2(input)
	if err != nil {
		t.Fatal(err)
	}
	for index := range input {
		input[index] = 'x'
	}
	if !bytes.Equal(parsed.Evidence, fixture.request.Evidence) {
		t.Fatal("parsed request evidence aliases caller bytes")
	}

	const goroutines = 32
	outputs := make(chan []byte, goroutines)
	errors := make(chan error, goroutines)
	var group sync.WaitGroup
	for index := 0; index < goroutines; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			alias := fixture.request
			alias.Evidence = fixture.request.Evidence
			raw, buildErr := CanonicalRequestV2(alias)
			outputs <- raw
			errors <- buildErr
		}()
	}
	group.Wait()
	close(outputs)
	close(errors)
	for buildErr := range errors {
		if buildErr != nil {
			t.Fatalf("concurrent aliased evidence: %v", buildErr)
		}
	}
	for raw := range outputs {
		if !bytes.Equal(raw, fixture.requestRaw) {
			t.Fatal("concurrent alias produced mixed request bytes")
		}
	}
}

func TestRequestFieldMutationAndCanonicalNegativesV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	mutations := []struct {
		name string
		edit func(*RequestV2)
	}{
		{"schema", func(v *RequestV2) { v.Schema += ".x" }},
		{"request-id", func(v *RequestV2) { v.RequestID = "BAD" }},
		{"idempotency-key", func(v *RequestV2) { v.IdempotencyKey = "x" }},
		{"operation", func(v *RequestV2) { v.Operation = "delete" }},
		{"state-namespace", func(v *RequestV2) { v.StateNamespace = "BAD" }},
		{"principal-binding", func(v *RequestV2) { v.PrincipalBindingSHA256 = zeroDigestV2 }},
		{"expected-state-sequence", func(v *RequestV2) { v.ExpectedStateSequence = 0 }},
		{"expected-state-sequence-overflow", func(v *RequestV2) { v.ExpectedStateSequence = ^uint64(0) }},
		{"expected-checkpoint", func(v *RequestV2) { v.ExpectedCheckpointSHA256 = zeroDigestV2 }},
		{"expected-pending", func(v *RequestV2) { v.ExpectedPendingPrepareSHA256 = ordinarySHA256V2([]byte("unexpected")) }},
		{"evidence-schema", func(v *RequestV2) { v.EvidenceSchema = "example.other.v1" }},
		{"evidence-digest", func(v *RequestV2) { v.EvidenceSHA256 = ordinarySHA256V2([]byte("other")) }},
		{"evidence", func(v *RequestV2) {
			v.Evidence = json.RawMessage(`{"schema":"example.prepare-evidence.v1","value":"other"}`)
		}},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			value := fixture.request
			value.Evidence = append(json.RawMessage(nil), fixture.request.Evidence...)
			test.edit(&value)
			raw, _ := json.Marshal(value)
			expectExactFailureV2(t, FailureCanonical, func() error { _, err := ParseCanonicalRequestV2(raw); return err }())
		})
	}

	canonicalNegatives := map[string][]byte{
		"empty":           nil,
		"unknown":         []byte(strings.Replace(goldenRequestV2, `"schema":`, `"unknown":1,"schema":`, 1)),
		"duplicate":       []byte(strings.Replace(goldenRequestV2, `"schema":`, `"schema":"x","schema":`, 1)),
		"trailing":        append(append([]byte(nil), fixture.requestRaw...), '\n'),
		"reordered":       []byte(strings.Replace(goldenRequestV2, `"schema":"w2cpay.finality-anchor-mutation-request.v2","request_id":"operation.example.prepare"`, `"request_id":"operation.example.prepare","schema":"w2cpay.finality-anchor-mutation-request.v2"`, 1)),
		"padded-evidence": []byte(strings.Replace(goldenRequestV2, `"evidence":{`, `"evidence": {`, 1)),
		"oversize":        bytes.Repeat([]byte{'x'}, MaximumDocumentV2+1),
	}
	for name, raw := range canonicalNegatives {
		t.Run(name, func(t *testing.T) {
			expectExactFailureV2(t, FailureCanonical, func() error { _, err := ParseCanonicalRequestV2(raw); return err }())
			if _, err := MutationRequestSHA256(raw); err == nil {
				t.Fatal("invalid request received a digest")
			}
			if _, err := BuildResultQueryFromCanonicalRequest(raw); err == nil {
				t.Fatal("invalid request built a query")
			}
		})
	}
}

func TestResponseEveryFieldMutationV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	otherDigest := ordinarySHA256V2([]byte("other"))
	mutations := []struct {
		name string
		edit func(*ResponseV2)
	}{
		{"schema", func(v *ResponseV2) { v.Schema += ".x" }},
		{"request-id", func(v *ResponseV2) { v.RequestID = "operation.other.prepare" }},
		{"idempotency-key", func(v *ResponseV2) { v.IdempotencyKey = "idem.other.prepare" }},
		{"operation", func(v *ResponseV2) { v.Operation = OperationFinalize }},
		{"mutation-request-digest", func(v *ResponseV2) { v.MutationRequestSHA256 = otherDigest }},
		{"status", func(v *ResponseV2) { v.Status = "PENDING" }},
		{"artifact-type", func(v *ResponseV2) { v.ArtifactType = finalityflooranchor.CheckpointSchemaV1 }},
		{"artifact-digest", func(v *ResponseV2) { v.ArtifactSHA256 = otherDigest }},
		{"artifact-base64", func(v *ResponseV2) { v.ArtifactBase64 += "=" }},
		{"sequence", func(v *ResponseV2) { v.WitnessStateSequence = 0 }},
		{"sequence-other", func(v *ResponseV2) { v.WitnessStateSequence++ }},
		{"current-checkpoint", func(v *ResponseV2) { v.CurrentCheckpointSHA256 = otherDigest }},
		{"pending-prepare", func(v *ResponseV2) { v.PendingPrepareSHA256 = otherDigest }},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			value := fixture.response
			test.edit(&value)
			raw, _ := json.Marshal(value)
			if _, err := VerifyResponseAgainstRequest(fixture.requestRaw, raw); err == nil {
				t.Fatal("mutated response accepted")
			}
		})
	}
}

func TestResponseCanonicalArtifactAndIntegerNegativesV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	unknown := []byte(strings.Replace(string(fixture.responseRaw), `"schema":`, `"unknown":1,"schema":`, 1))
	duplicate := []byte(strings.Replace(string(fixture.responseRaw), `"schema":`, `"schema":"x","schema":`, 1))
	reordered := []byte(strings.Replace(string(fixture.responseRaw), `"schema":"w2cpay.finality-anchor-mutation-response.v2","request_id":"operation.example.prepare"`, `"request_id":"operation.example.prepare","schema":"w2cpay.finality-anchor-mutation-response.v2"`, 1))
	overflow := []byte(strings.Replace(string(fixture.responseRaw), `"witness_state_sequence":42`, `"witness_state_sequence":18446744073709551616`, 1))
	for name, raw := range map[string][]byte{
		"empty":         nil,
		"unknown":       unknown,
		"duplicate":     duplicate,
		"trailing":      append(append([]byte(nil), fixture.responseRaw...), '\n'),
		"reordered":     reordered,
		"uint-overflow": overflow,
		"oversize":      bytes.Repeat([]byte{'x'}, MaximumDocumentV2+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCanonicalResponseV2(raw); err == nil {
				t.Fatal("noncanonical response accepted")
			}
			if _, err := MutationResponseSHA256(raw); err == nil {
				t.Fatal("noncanonical response received digest")
			}
		})
	}

	value := fixture.response
	noncanonicalArtifact := append(append([]byte(nil), fixture.prepareRaw...), '\n')
	value.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(noncanonicalArtifact)
	value.ArtifactSHA256 = ordinarySHA256V2(noncanonicalArtifact)
	value.PendingPrepareSHA256 = value.ArtifactSHA256
	raw, _ := json.Marshal(value)
	expectExactFailureV2(t, FailureArtifact, func() error { _, err := ParseCanonicalResponseV2(raw); return err }())

	value = fixture.response
	noncanonicalTime := bytes.Replace(fixture.prepareRaw,
		[]byte("2026-08-09T01:00:00.000000Z"),
		[]byte("2026-08-09T01:00:00Z"), 1)
	value.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(noncanonicalTime)
	value.ArtifactSHA256 = ordinarySHA256V2(noncanonicalTime)
	value.PendingPrepareSHA256 = value.ArtifactSHA256
	raw, _ = json.Marshal(value)
	expectExactFailureV2(t, FailureArtifact, func() error { _, err := ParseCanonicalResponseV2(raw); return err }())
}

func TestCrossBindingSubstitutionsAndTypeSwapV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	request := fixture.request
	request.RequestID = "operation.substitute.prepare"
	requestRaw, _ := CanonicalRequestV2(request)
	if _, err := VerifyResponseAgainstRequest(requestRaw, fixture.responseRaw); ClassOf(err) != FailureBinding {
		t.Fatalf("request identity substitution class: %v", err)
	}

	request = fixture.request
	request.ExpectedCheckpointSHA256 = ordinarySHA256V2([]byte("fork"))
	requestRaw, _ = CanonicalRequestV2(request)
	if _, err := VerifyResponseAgainstRequest(requestRaw, fixture.responseRaw); ClassOf(err) != FailureBinding {
		t.Fatalf("checkpoint substitution class: %v", err)
	}

	typeSwap := fixture.response
	typeSwap.ArtifactType = finalityflooranchor.CheckpointSchemaV1
	raw, _ := json.Marshal(typeSwap)
	if _, err := ParseCanonicalResponseV2(raw); ClassOf(err) != FailureArtifact {
		t.Fatalf("prepare/checkpoint type swap class: %v", err)
	}

	finalizeTypeSwap := fixture.finalizeResponse
	finalizeTypeSwap.ArtifactType = finalityflooranchor.PrepareSchemaV1
	raw, _ = json.Marshal(finalizeTypeSwap)
	if _, err := ParseCanonicalResponseV2(raw); ClassOf(err) != FailureArtifact {
		t.Fatalf("checkpoint/prepare type swap class: %v", err)
	}

	digestSwap := fixture.response
	digestSwap.ArtifactSHA256 = ordinarySHA256V2([]byte("different-artifact"))
	digestSwap.PendingPrepareSHA256 = digestSwap.ArtifactSHA256
	raw, _ = json.Marshal(digestSwap)
	if _, err := ParseCanonicalResponseV2(raw); ClassOf(err) != FailureDigest {
		t.Fatalf("artifact digest substitution class: %v", err)
	}

	padded := fixture.response
	padded.ArtifactBase64 += "="
	raw, _ = json.Marshal(padded)
	if _, err := ParseCanonicalResponseV2(raw); ClassOf(err) != FailureArtifact {
		t.Fatalf("padded artifact class: %v", err)
	}
}

func TestResultQueryCanonicalNegativesV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	raw, _ := BuildResultQueryFromCanonicalRequest(fixture.requestRaw)
	query, _ := ParseCanonicalResultQueryV1(raw)
	mutations := []ResultQueryV1{
		{Schema: "wrong", StateNamespace: query.StateNamespace, PrincipalBindingSHA256: query.PrincipalBindingSHA256, Operation: query.Operation, IdempotencyKey: query.IdempotencyKey, MutationRequestSHA256: query.MutationRequestSHA256},
		{Schema: query.Schema, StateNamespace: "BAD", PrincipalBindingSHA256: query.PrincipalBindingSHA256, Operation: query.Operation, IdempotencyKey: query.IdempotencyKey, MutationRequestSHA256: query.MutationRequestSHA256},
		{Schema: query.Schema, StateNamespace: query.StateNamespace, PrincipalBindingSHA256: zeroDigestV2, Operation: query.Operation, IdempotencyKey: query.IdempotencyKey, MutationRequestSHA256: query.MutationRequestSHA256},
		{Schema: query.Schema, StateNamespace: query.StateNamespace, PrincipalBindingSHA256: query.PrincipalBindingSHA256, Operation: "delete", IdempotencyKey: query.IdempotencyKey, MutationRequestSHA256: query.MutationRequestSHA256},
		{Schema: query.Schema, StateNamespace: query.StateNamespace, PrincipalBindingSHA256: query.PrincipalBindingSHA256, Operation: query.Operation, IdempotencyKey: "x", MutationRequestSHA256: query.MutationRequestSHA256},
		{Schema: query.Schema, StateNamespace: query.StateNamespace, PrincipalBindingSHA256: query.PrincipalBindingSHA256, Operation: query.Operation, IdempotencyKey: query.IdempotencyKey, MutationRequestSHA256: zeroDigestV2},
	}
	for _, value := range mutations {
		candidate, _ := json.Marshal(value)
		expectExactFailureV2(t, FailureCanonical, func() error { _, err := ParseCanonicalResultQueryV1(candidate); return err }())
	}
	for _, candidate := range [][]byte{
		append(append([]byte(nil), raw...), '\n'),
		[]byte(strings.Replace(string(raw), `"schema":`, `"extra":1,"schema":`, 1)),
		[]byte(strings.Replace(string(raw), `"schema":`, `"schema":"x","schema":`, 1)),
	} {
		expectExactFailureV2(t, FailureCanonical, func() error { _, err := ParseCanonicalResultQueryV1(candidate); return err }())
	}
	for name, edit := range map[string]func(*ResultQueryV1){
		"namespace":      func(value *ResultQueryV1) { value.StateNamespace = "floor.secondary" },
		"principal":      func(value *ResultQueryV1) { value.PrincipalBindingSHA256 = ordinarySHA256V2([]byte("other-principal")) },
		"operation":      func(value *ResultQueryV1) { value.Operation = OperationFinalize },
		"key":            func(value *ResultQueryV1) { value.IdempotencyKey = "idem.other.prepare" },
		"request-digest": func(value *ResultQueryV1) { value.MutationRequestSHA256 = ordinarySHA256V2([]byte("other-request")) },
	} {
		t.Run("derived-"+name, func(t *testing.T) {
			value := query
			edit(&value)
			candidate, err := canonicalResultQueryV1(value)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyResultQueryAgainstCanonicalRequest(fixture.requestRaw, candidate); ClassOf(err) != FailureBinding {
				t.Fatalf("independently reported query accepted: %v", err)
			}
		})
	}
}

func TestStableFailureABIAndBuilderRejectionsV2(t *testing.T) {
	want := map[FailureClass]int{
		FailureCanonical: 183,
		FailureDigest:    184,
		FailureArtifact:  185,
		FailureBinding:   186,
		FailureInternal:  187,
	}
	for class, code := range want {
		if class.ExitCode() != code {
			t.Fatalf("%s exit=%d want=%d", class, class.ExitCode(), code)
		}
	}
	if ClassOf(nil) != FailureInternal {
		t.Fatal("nil error did not fail internal")
	}
	if _, err := CanonicalRequestV2(RequestV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty request builder: %v", err)
	}
	if _, err := CanonicalResponseV2(ResponseV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty response builder: %v", err)
	}
	if _, err := canonicalResultQueryV1(ResultQueryV1{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty query builder: %v", err)
	}

	fixture := newExactFixtureV2(t)
	largeRequest := fixture.request
	largeRequest.Evidence = json.RawMessage(`{"schema":"example.prepare-evidence.v1","value":"` + strings.Repeat("x", MaximumDocumentV2-128) + `"}`)
	largeRequest.EvidenceSHA256 = ordinarySHA256V2(largeRequest.Evidence)
	if _, err := CanonicalRequestV2(largeRequest); ClassOf(err) != FailureCanonical {
		t.Fatalf("oversized built request: %v", err)
	}

	prepare, err := finalityflooranchor.ParseCanonicalPrepareV1(fixture.prepareRaw)
	if err != nil {
		t.Fatal(err)
	}
	prepare.Signatures[0].Signature = strings.Repeat("A", 196000)
	largeArtifact, err := finalityflooranchor.CanonicalPrepareV1(prepare)
	if err != nil || len(largeArtifact) >= MaximumDocumentV2 {
		t.Fatalf("large artifact fixture: size=%d err=%v", len(largeArtifact), err)
	}
	largeResponse := fixture.response
	largeResponse.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(largeArtifact)
	largeResponse.ArtifactSHA256 = ordinarySHA256V2(largeArtifact)
	largeResponse.PendingPrepareSHA256 = largeResponse.ArtifactSHA256
	if _, err := CanonicalResponseV2(largeResponse); ClassOf(err) != FailureCanonical {
		t.Fatalf("oversized built response: %v", err)
	}
}

func TestSQLBigintCounterBoundsV2(t *testing.T) {
	fixture := newExactFixtureV2(t)
	sqlMax := uint64(math.MaxInt64)
	overSQLMax := sqlMax + 1

	request := fixture.request
	request.ExpectedStateSequence = sqlMax
	requestRaw := mustCanonicalRequestV2(t, request)
	requestDigest, err := MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	response := fixture.response
	response.MutationRequestSHA256 = requestDigest
	response.WitnessStateSequence = sqlMax
	responseRaw := mustCanonicalResponseV2(t, response)
	if _, err := VerifyResponseAgainstRequest(requestRaw, responseRaw); ClassOf(err) != FailureBinding {
		t.Fatalf("terminal SQL bigint sequence advanced: %v", err)
	}
	request.ExpectedStateSequence = overSQLMax
	if _, err := CanonicalRequestV2(request); ClassOf(err) != FailureCanonical {
		t.Fatalf("request sequence above SQL bigint accepted: %v", err)
	}
	overRequestRaw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyResponseAgainstRequest(overRequestRaw, responseRaw); ClassOf(err) != FailureCanonical {
		t.Fatalf("verifier accepted request sequence above SQL bigint: %v", err)
	}
	response.WitnessStateSequence = overSQLMax
	if _, err := CanonicalResponseV2(response); ClassOf(err) != FailureCanonical {
		t.Fatalf("response sequence above SQL bigint accepted: %v", err)
	}
	overResponseRaw, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyResponseAgainstRequest(requestRaw, overResponseRaw); ClassOf(err) != FailureCanonical {
		t.Fatalf("verifier accepted response sequence above SQL bigint: %v", err)
	}

	prepareEvidence, err := ParseCanonicalPrepareEvidenceV2(fixture.request.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	prepareEvidence.CurrentEpoch = sqlMax - 1
	prepareEvidence.NextEpoch = sqlMax
	if _, err := CanonicalPrepareEvidenceV2(prepareEvidence); err != nil {
		t.Fatalf("Prepare SQL bigint boundary rejected: %v", err)
	}
	prepareEvidence.CurrentEpoch = sqlMax
	prepareEvidence.NextEpoch = overSQLMax
	if _, err := CanonicalPrepareEvidenceV2(prepareEvidence); ClassOf(err) != FailureCanonical {
		t.Fatalf("Prepare epoch above SQL bigint accepted: %v", err)
	}

	finalizeEvidence, err := ParseCanonicalFinalizeEvidenceV2(fixture.finalizeRequest.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	finalizeEvidence.NextEpoch = sqlMax
	if _, err := CanonicalFinalizeEvidenceV2(finalizeEvidence); err != nil {
		t.Fatalf("Finalize SQL bigint boundary rejected: %v", err)
	}
	finalizeEvidence.NextEpoch = overSQLMax
	if _, err := CanonicalFinalizeEvidenceV2(finalizeEvidence); ClassOf(err) != FailureCanonical {
		t.Fatalf("Finalize epoch above SQL bigint accepted: %v", err)
	}
}

func newExactFixtureV2(t *testing.T) exactFixtureV2 {
	t.Helper()
	prepareEvidence := PrepareEvidenceV2{
		Schema:               PrepareEvidenceSchemaV2,
		CurrentEpoch:         41,
		CurrentFloorSHA256:   ordinarySHA256V2([]byte("floor-41")),
		NextEpoch:            42,
		NextFloorSHA256:      ordinarySHA256V2([]byte("floor-42")),
		HandoffReceiptSHA256: ordinarySHA256V2([]byte("handoff")),
		PendingStateSHA256:   ordinarySHA256V2([]byte("pending-floor")),
		TransitionOperation:  "commit-bundle",
	}
	evidenceRaw, err := CanonicalPrepareEvidenceV2(prepareEvidence)
	if err != nil {
		t.Fatal(err)
	}
	evidence := json.RawMessage(evidenceRaw)
	request := RequestV2{
		Schema:                       RequestSchemaV2,
		RequestID:                    "operation.example.prepare",
		IdempotencyKey:               "idem.example.prepare",
		Operation:                    OperationPrepare,
		StateNamespace:               "floor.primary",
		PrincipalBindingSHA256:       ordinarySHA256V2([]byte("principal.primary")),
		ExpectedStateSequence:        41,
		ExpectedCheckpointSHA256:     ordinarySHA256V2([]byte("checkpoint-41")),
		ExpectedPendingPrepareSHA256: zeroDigestV2,
		EvidenceSchema:               PrepareEvidenceSchemaV2,
		EvidenceSHA256:               ordinarySHA256V2(evidence),
		Evidence:                     evidence,
	}
	requestRaw := mustCanonicalRequestV2(t, request)
	prepare := finalityflooranchor.PrepareV1{
		Schema:                    finalityflooranchor.PrepareSchemaV1,
		VerificationPolicyVersion: 1,
		WitnessSetID:              "witness.example",
		CurrentCheckpointSHA256:   request.ExpectedCheckpointSHA256,
		CurrentEpoch:              41,
		CurrentFloorSHA256:        ordinarySHA256V2([]byte("floor-41")),
		NextEpoch:                 42,
		NextFloorSHA256:           ordinarySHA256V2([]byte("floor-42")),
		HandoffReceiptSHA256:      ordinarySHA256V2([]byte("handoff")),
		Operation:                 "commit-bundle",
		Nonce:                     base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		IssuedAt:                  "2026-08-09T01:00:00.000000Z",
		ExpiresAt:                 "2026-08-09T01:05:00.000000Z",
		Signatures:                []finalityflooranchor.SignatureV1{{KeyID: "key.a", Signature: "AA"}},
	}
	prepareRaw, err := finalityflooranchor.CanonicalPrepareV1(prepare)
	if err != nil {
		t.Fatal(err)
	}
	requestDigest, _ := MutationRequestSHA256(requestRaw)
	prepareDigest := ordinarySHA256V2(prepareRaw)
	response := ResponseV2{
		Schema:                  ResponseSchemaV2,
		RequestID:               request.RequestID,
		IdempotencyKey:          request.IdempotencyKey,
		Operation:               request.Operation,
		MutationRequestSHA256:   requestDigest,
		Status:                  StatusOK,
		ArtifactType:            finalityflooranchor.PrepareSchemaV1,
		ArtifactSHA256:          prepareDigest,
		ArtifactBase64:          base64.RawURLEncoding.EncodeToString(prepareRaw),
		WitnessStateSequence:    42,
		CurrentCheckpointSHA256: request.ExpectedCheckpointSHA256,
		PendingPrepareSHA256:    prepareDigest,
	}
	responseRaw := mustCanonicalResponseV2(t, response)

	finalizeEvidenceRaw, err := CanonicalFinalizeEvidenceV2(FinalizeEvidenceV2{
		Schema:                FinalizeEvidenceSchemaV2,
		ExpectedPrepareSHA256: prepareDigest,
		PendingStateSHA256:    prepareEvidence.PendingStateSHA256,
		NextEpoch:             prepare.NextEpoch,
		NextFloorSHA256:       prepare.NextFloorSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	finalizeEvidence := json.RawMessage(finalizeEvidenceRaw)
	finalizeRequest := RequestV2{
		Schema:                       RequestSchemaV2,
		RequestID:                    "operation.example.finalize",
		IdempotencyKey:               "idem.example.finalize",
		Operation:                    OperationFinalize,
		StateNamespace:               request.StateNamespace,
		PrincipalBindingSHA256:       request.PrincipalBindingSHA256,
		ExpectedStateSequence:        42,
		ExpectedCheckpointSHA256:     request.ExpectedCheckpointSHA256,
		ExpectedPendingPrepareSHA256: prepareDigest,
		EvidenceSchema:               FinalizeEvidenceSchemaV2,
		EvidenceSHA256:               ordinarySHA256V2(finalizeEvidence),
		Evidence:                     finalizeEvidence,
	}
	finalizeRaw := mustCanonicalRequestV2(t, finalizeRequest)
	checkpoint := finalityflooranchor.CheckpointV1{
		Schema:                    finalityflooranchor.CheckpointSchemaV1,
		VerificationPolicyVersion: 1,
		WitnessSetID:              "witness.example",
		Epoch:                     42,
		FloorSHA256:               prepare.NextFloorSHA256,
		PreviousCheckpointSHA256:  finalizeRequest.ExpectedCheckpointSHA256,
		PrepareSHA256:             prepareDigest,
		IssuedAt:                  "2026-08-09T01:04:00.000000Z",
		ExpiresAt:                 "2026-08-10T01:04:00.000000Z",
		Signatures:                []finalityflooranchor.SignatureV1{{KeyID: "key.a", Signature: "AA"}},
	}
	checkpointRaw, err := finalityflooranchor.CanonicalCheckpointV1(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	finalizeRequestDigest, _ := MutationRequestSHA256(finalizeRaw)
	checkpointDigest := ordinarySHA256V2(checkpointRaw)
	finalizeResponse := ResponseV2{
		Schema:                  ResponseSchemaV2,
		RequestID:               finalizeRequest.RequestID,
		IdempotencyKey:          finalizeRequest.IdempotencyKey,
		Operation:               finalizeRequest.Operation,
		MutationRequestSHA256:   finalizeRequestDigest,
		Status:                  StatusOK,
		ArtifactType:            finalityflooranchor.CheckpointSchemaV1,
		ArtifactSHA256:          checkpointDigest,
		ArtifactBase64:          base64.RawURLEncoding.EncodeToString(checkpointRaw),
		WitnessStateSequence:    43,
		CurrentCheckpointSHA256: checkpointDigest,
		PendingPrepareSHA256:    zeroDigestV2,
	}
	finalizeResponseRaw := mustCanonicalResponseV2(t, finalizeResponse)
	return exactFixtureV2{
		request:             request,
		requestRaw:          requestRaw,
		response:            response,
		responseRaw:         responseRaw,
		prepareRaw:          prepareRaw,
		finalizeRequest:     finalizeRequest,
		finalizeRaw:         finalizeRaw,
		finalizeResponse:    finalizeResponse,
		finalizeResponseRaw: finalizeResponseRaw,
		checkpointRaw:       checkpointRaw,
	}
}

func mustCanonicalRequestV2(t *testing.T, value RequestV2) []byte {
	t.Helper()
	raw, err := CanonicalRequestV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustCanonicalResponseV2(t *testing.T, value ResponseV2) []byte {
	t.Helper()
	raw, err := CanonicalResponseV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func expectExactFailureV2(t *testing.T, want FailureClass, err error) {
	t.Helper()
	if err == nil || ClassOf(err) != want {
		t.Fatalf("failure=%v class=%s want=%s", err, ClassOf(err), want)
	}
}
