package finalitysecondobserver

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
)

const SyncStatusSchemaV1 = "w2cpay.routinator-sync-status.v1"
const maximumSyncStatusSize = 32 << 10

type SyncStatusReceiptV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	InstanceID                string `json:"instance_id"`
	BuildSHA256               string `json:"build_sha256"`
	TALSetSHA256              string `json:"tal_set_sha256"`
	SPKISHA256                string `json:"spki_sha256"`
	EvidenceSHA256            string `json:"evidence_sha256"`
	SynchronizedAt            string `json:"synchronized_at"`
}

type pinnedSyncStatus struct{ value RoutinatorSyncStatus }

func NewPinnedSyncStatusProvider(canonicalJSON []byte, expectedSHA256 string) (SyncStatusProvider, error) {
	if len(canonicalJSON) == 0 || len(canonicalJSON) > maximumSyncStatusSize || !validDigest(expectedSHA256) || scanShape(canonicalJSON) != nil || subtle.ConstantTimeCompare([]byte(shaHex(canonicalJSON)), []byte(expectedSHA256)) != 1 {
		return nil, fail(FailureTrustPin, ReasonPin)
	}
	decoder := json.NewDecoder(bytes.NewReader(canonicalJSON))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var value SyncStatusReceiptV1
	if decoder.Decode(&value) != nil {
		return nil, fail(FailureTrustPin, ReasonInput)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, fail(FailureTrustPin, ReasonInput)
	}
	canonical, err := json.Marshal(value)
	synchronizedAt, ok := parseTime(value.SynchronizedAt)
	if err != nil || !bytes.Equal(canonicalJSON, canonical) || value.Schema != SyncStatusSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 || value.InstanceID == "" || !validDigest(value.BuildSHA256) || !validDigest(value.TALSetSHA256) || !validDigest(value.SPKISHA256) || !validDigest(value.EvidenceSHA256) || !ok {
		return nil, fail(FailureTrustPin, ReasonInput)
	}
	return &pinnedSyncStatus{value: RoutinatorSyncStatus{InstanceID: value.InstanceID, BuildSHA256: value.BuildSHA256, TALSetSHA256: value.TALSetSHA256, SPKISHA256: value.SPKISHA256, EvidenceSHA256: value.EvidenceSHA256, SynchronizedAt: synchronizedAt}}, nil
}
func (provider *pinnedSyncStatus) Status(ctx context.Context) (RoutinatorSyncStatus, error) {
	if provider == nil || ctx == nil {
		return RoutinatorSyncStatus{}, fail(FailureInternal, ReasonContext)
	}
	if err := ctx.Err(); err != nil {
		return RoutinatorSyncStatus{}, fail(FailureInternal, ReasonContext)
	}
	return provider.value, nil
}

func CanonicalSyncStatusReceiptV1(value SyncStatusReceiptV1) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > maximumSyncStatusSize {
		return nil, fail(FailureInternal, ReasonContext)
	}
	return raw, nil
}
