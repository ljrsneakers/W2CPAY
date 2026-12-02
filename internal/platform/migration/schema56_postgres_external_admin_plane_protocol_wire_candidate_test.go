package migration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolWireFactRoundTrips(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	credential := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	hba := schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential)
	stopped := sha256.Sum256([]byte("stopped-receipt"))
	crash, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector,
		stopped,
		sha256.Sum256([]byte("crash-owner")),
		17,
		sha256.Sum256([]byte("external-authority")),
	)
	if err != nil {
		t.Fatal(err)
	}

	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	selectorGot, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	if err != nil || selectorGot != selector {
		t.Fatalf("selector round trip err=%v equal=%v", err, selectorGot == selector)
	}

	leaseRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		t.Fatal(err)
	}
	leaseGot, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, leaseRaw)
	if err != nil || !reflect.DeepEqual(leaseGot, evidence) {
		t.Fatalf("lease round trip err=%v equal=%v", err, reflect.DeepEqual(leaseGot, evidence))
	}

	credentialRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, credential)
	if err != nil {
		t.Fatal(err)
	}
	credentialGot, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(selector, evidence, credentialRaw)
	if err != nil || credentialGot != credential {
		t.Fatalf("credential round trip err=%v equal=%v", err, credentialGot == credential)
	}

	hbaRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeHBAReceipt(evidence, credential, hba)
	if err != nil {
		t.Fatal(err)
	}
	hbaGot, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeHBAReceipt(evidence, credential, hbaRaw)
	if err != nil || hbaGot != hba {
		t.Fatalf("HBA round trip err=%v equal=%v", err, hbaGot == hba)
	}

	crashRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashOwnerEvidence(selector, stopped, crash)
	if err != nil {
		t.Fatal(err)
	}
	crashGot, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashOwnerEvidence(selector, stopped, crashRaw)
	if err != nil || crashGot != crash {
		t.Fatalf("crash round trip err=%v equal=%v", err, crashGot == crash)
	}

	all := [][]byte{selectorRaw, leaseRaw, credentialRaw, hbaRaw, crashRaw}
	for i, raw := range all {
		for j, other := range all {
			if i == j || bytes.Equal(raw, other) {
				continue
			}
			switch i {
			case 0:
				_, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(other)
			case 1:
				_, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, other)
			case 2:
				_, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(selector, evidence, other)
			case 3:
				_, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeHBAReceipt(evidence, credential, other)
			case 4:
				_, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashOwnerEvidence(selector, stopped, other)
			}
			if err == nil {
				t.Fatalf("decoder %d accepted fact domain %d", i, j)
			}
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolWireBindsExactControlSessions(t *testing.T) {
	selector, evidence, _, sessions :=
		schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeControlSessionsCandidate(
		selector, evidence, sessions,
	)
	if err != nil {
		t.Fatal(err)
	}
	got, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeControlSessionsCandidate(
		selector, evidence, raw,
	)
	if err != nil || !reflect.DeepEqual(got, sessions) {
		t.Fatalf("control-session round trip err=%v equal=%v", err, reflect.DeepEqual(got, sessions))
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeControlSessionsCandidate(
		selector, evidence, tampered,
	); err == nil {
		t.Fatal("tampered control-session roster accepted")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolWireBindsExactCrashControlSessions(t *testing.T) {
	selector, _, _, sessions := schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	stopped := sha256.Sum256([]byte("wire-crash-controls-stopped"))
	evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector, stopped, sha256.Sum256([]byte("wire-crash-controls-owner")), 19,
		sha256.Sum256([]byte("wire-crash-controls-authority")),
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashControlSessionsCandidate(
		selector, evidence, sessions,
	)
	if err != nil {
		t.Fatal(err)
	}
	got, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashControlSessionsCandidate(
		selector, evidence, raw,
	)
	if err != nil || !reflect.DeepEqual(got, sessions) {
		t.Fatalf("crash control-session round trip err=%v equal=%v", err, reflect.DeepEqual(got, sessions))
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeControlSessionsCandidate(
		selector, schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector), raw,
	); err == nil {
		t.Fatal("change decoder accepted crash control-session fact domain")
	}
	tampered := evidence
	tampered.ownerID = sha256.Sum256([]byte("different-crash-owner"))
	tampered.factsSHA256 = schema56PostgresExternalAdminPlaneCrashOwnerEvidenceSHA256(tampered)
	if _, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashControlSessionsCandidate(
		selector, tampered, raw,
	); err == nil {
		t.Fatal("crash control-session roster accepted different owner evidence")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolWireBindsPinnedHostAdminSession(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	receipt := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	receipt.adminControlSession = postgresControlSessionIdentity{
		Name:                    schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
		PID:                     5601,
		BackendStart:            time.Unix(1_788_000_000, 123_456_000).UTC(),
		ApplicationName:         "w2cpay/schema56-host-agent-credential-candidate",
		SessionUser:             "postgres",
		CurrentUser:             "postgres",
		DatabaseOID:             selector.targetDatabaseOID,
		DatabaseName:            selector.targetDatabaseName,
		ClusterSystemIdentifier: selector.clusterSystemID,
	}
	receipt.adminSessionSHA256 = schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(
		receipt.adminControlSession,
	)
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt)
	if schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, receipt) != nil {
		t.Fatal("pinned host administrator receipt was rejected")
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(
		selector, evidence, receipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	got, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(
		selector, evidence, raw,
	)
	if err != nil || got != receipt {
		t.Fatalf("pinned host administrator receipt round trip err=%v equal=%v", err, got == receipt)
	}
	identityRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodePinnedAdminSessionCandidate(
		selector, evidence, receipt.adminControlSession,
	)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := schema56PostgresExternalAdminPlaneProtocolWireDecodePinnedAdminSessionCandidate(
		selector, evidence, identityRaw,
	)
	if err != nil || identity != receipt.adminControlSession {
		t.Fatalf("pinned host administrator live proof round trip err=%v equal=%v", err, identity == receipt.adminControlSession)
	}
	driftedSelector := selector
	driftedSelector.generation++
	driftedEvidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		driftedSelector, sha256.Sum256([]byte("pinned-admin-drifted-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolWireDecodePinnedAdminSessionCandidate(
		driftedSelector, driftedEvidence, identityRaw,
	); err == nil {
		t.Fatal("accepted pinned host administrator proof from another lease")
	}
	tamperedIdentityRaw := append([]byte(nil), identityRaw...)
	tamperedIdentityRaw[len(tamperedIdentityRaw)-1] ^= 0xff
	if _, err := schema56PostgresExternalAdminPlaneProtocolWireDecodePinnedAdminSessionCandidate(
		selector, evidence, tamperedIdentityRaw,
	); err == nil {
		t.Fatal("accepted tampered pinned host administrator proof")
	}
	for name, mutate := range map[string]func(*schema56PostgresExternalAdminPlaneCredentialFenceReceipt){
		"pid": func(value *schema56PostgresExternalAdminPlaneCredentialFenceReceipt) {
			value.adminControlSession.PID++
		},
		"backend start": func(value *schema56PostgresExternalAdminPlaneCredentialFenceReceipt) {
			value.adminControlSession.BackendStart = value.adminControlSession.BackendStart.Add(time.Microsecond)
		},
		"role": func(value *schema56PostgresExternalAdminPlaneCredentialFenceReceipt) {
			value.adminControlSession.CurrentUser = "other_admin"
		},
		"digest": func(value *schema56PostgresExternalAdminPlaneCredentialFenceReceipt) {
			value.adminSessionSHA256[0] ^= 0xff
		},
	} {
		drifted := receipt
		mutate(&drifted)
		if schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, drifted) == nil {
			t.Fatalf("accepted pinned host administrator %s drift", name)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolWireRejectsTamperAndTrailingBytes(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	cases := [][]byte{
		nil,
		raw[:len(raw)-1],
		append(append([]byte(nil), raw...), 0),
		bytes.Repeat([]byte{1}, schema56PostgresExternalAdminPlaneProtocolWireMaximumFact+1),
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 1
	cases = append(cases, tampered)
	for i, candidate := range cases {
		if _, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(candidate); err == nil {
			t.Fatalf("tamper case %d accepted", i)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolWireCanonicalJSONAndExactShapes(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	idDigest := sha256.Sum256([]byte("request-id"))
	id := hex.EncodeToString(idDigest[:])
	request := schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
		Schema:      schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:   schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		RequestID:   id,
		SelectorHex: hex.EncodeToString(selectorRaw),
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	got, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeRequest(raw)
	if err != nil || got != request {
		t.Fatalf("request round trip err=%v equal=%v raw=%s", err, got == request, raw)
	}
	invalidRaw := [][]byte{
		append([]byte(" "), raw...),
		append(append([]byte(nil), raw...), '\n'),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"unknown":1,"schema":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"duplicate","schema":`), 1),
	}
	for i, candidate := range invalidRaw {
		if _, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeRequest(candidate); err == nil {
			t.Fatalf("noncanonical JSON case %d accepted: %s", i, candidate)
		}
	}

	request.SessionID = id
	request.SessionKey = id
	if _, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(request); err == nil {
		t.Fatal("acquire request accepted forbidden session fields")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolWireResponseAndResolveShapes(t *testing.T) {
	idDigest := sha256.Sum256([]byte("request-id"))
	requestDigest := sha256.Sum256([]byte("request"))
	id := hex.EncodeToString(idDigest[:])
	requestSHA := hex.EncodeToString(requestDigest[:])
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		t.Fatal(err)
	}
	sessionDigest := sha256.Sum256([]byte("session"))
	sessionKeyDigest := sha256.Sum256([]byte("session-key"))
	response := schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		Schema:           schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:        schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		RequestID:        id,
		RequestSHA256:    requestSHA,
		SessionID:        hex.EncodeToString(sessionDigest[:]),
		SessionKey:       hex.EncodeToString(sessionKeyDigest[:]),
		LeaseEvidenceHex: hex.EncodeToString(evidenceRaw),
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	got, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeResponse(raw)
	if err != nil || got != response {
		t.Fatalf("response round trip err=%v equal=%v", err, got == response)
	}

	resolve := schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		Schema:               schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:            schema56PostgresExternalAdminPlaneProtocolWireResolve,
		RequestID:            id,
		RequestSHA256:        requestSHA,
		Disposition:          schema56PostgresExternalAdminPlaneProtocolWireCommitted,
		CommittedResponseHex: hex.EncodeToString(raw),
	}
	resolveRaw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(resolve)
	if err != nil {
		t.Fatal(err)
	}
	resolveGot, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeResponse(resolveRaw)
	if err != nil || resolveGot != resolve {
		t.Fatalf("resolve round trip err=%v equal=%v", err, resolveGot == resolve)
	}
	resolve.Disposition = schema56PostgresExternalAdminPlaneProtocolWirePending
	if _, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(resolve); err == nil {
		t.Fatal("pending resolve accepted a committed response")
	}
}
