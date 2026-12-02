package migration

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake struct {
	mu    sync.Mutex
	trace []string
	err   error
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake) fenceExactCredentialSet(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.trace = append(fake.trace, "credential")
	if fake.err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, fake.err
	}
	return schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence), nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake) closeExactHostAdmission(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.trace = append(fake.trace, "hba")
	if fake.err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, fake.err
	}
	return schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential), nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake) pinnedAdminSessionIdentityCandidate(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.trace = append(fake.trace, "pinned-admin")
	if fake.err != nil {
		return postgresControlSessionIdentity{}, fake.err
	}
	return postgresControlSessionIdentity{
		Name:                    schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
		PID:                     9876,
		BackendStart:            time.Unix(1700000000, 1234).UTC(),
		ApplicationName:         "w2cpay/schema56-host-agent-credential-candidate",
		SessionUser:             "postgres",
		CurrentUser:             "postgres",
		DatabaseOID:             selector.targetDatabaseOID,
		DatabaseName:            selector.targetDatabaseName,
		ClusterSystemIdentifier: selector.clusterSystemID,
	}, nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake) closePinnedAdminSessionForLeaseCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.trace = append(fake.trace, "close-pinned-admin")
	return fake.err
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake) attestRolePasswordsNullCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.trace = append(fake.trace, "password-null")
	if fake.err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, fake.err
	}
	roles, roleSetSHA256, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	adminRole := request.expectedAdminRole
	if adminRole == "" {
		adminRole = "postgres"
	}
	attestation := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{
		selectorSHA256:  schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(request.selector),
		clusterSystemID: request.selector.clusterSystemID, targetDatabaseOID: request.selector.targetDatabaseOID,
		targetDatabaseName: request.selector.targetDatabaseName, adminRole: adminRole,
		roleACLFenceSHA256: request.roleACLFenceSHA256, roleSetSHA256: roleSetSHA256,
		roleCount: uint32(len(roles)),
	}
	attestation.factsSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationSHA256Candidate(attestation)
	return attestation, nil
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentRoundTripCandidate(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	backend := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake{}
	server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerWithPasswordNullCandidate(
		backend, backend,
	)
	if err != nil {
		t.Fatal(err)
	}
	serverErrors := make(chan error, 5)
	dial := func(ctx context.Context) (net.Conn, error) {
		client, service := net.Pipe()
		go func() { serverErrors <- server.serveConnectionCandidate(ctx, service) }()
		return client, nil
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate(dial)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	credential, err := client.fenceExactCredentialSet(ctx, selector, evidence)
	if err != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, credential) != nil {
		t.Fatalf("credential receipt refused: %v", err)
	}
	hba, err := client.closeExactHostAdmission(ctx, selector, evidence, credential)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, hba) != nil {
		t.Fatalf("HBA receipt refused: %v", err)
	}
	pinnedAdmin, err := client.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence)
	if err != nil || pinnedAdmin.Name != schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate ||
		pinnedAdmin.DatabaseOID != selector.targetDatabaseOID || pinnedAdmin.DatabaseName != selector.targetDatabaseName ||
		pinnedAdmin.ClusterSystemIdentifier != selector.clusterSystemID {
		t.Fatalf("pinned-admin attestation refused: %#v/%v", pinnedAdmin, err)
	}
	roleACL := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidRoleACLReceiptCandidate(t)
	passwordNull, err := client.attestExactRolePasswordsNull(
		ctx, selector, evidence, roleACL,
	)
	proofRequest, proofErr := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleACL,
	)
	if err != nil || proofErr != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
			proofRequest, passwordNull,
		) != nil {
		t.Fatalf("password-null attestation refused: %v/%v", err, proofErr)
	}
	if err := client.closePinnedAdminSessionForLeaseCandidate(ctx, selector, evidence); err != nil {
		t.Fatalf("pinned-admin close refused: %v", err)
	}
	for range 5 {
		if err := <-serverErrors; err != nil {
			t.Fatal(err)
		}
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.trace) != 5 || backend.trace[0] != "credential" || backend.trace[1] != "hba" ||
		backend.trace[2] != "pinned-admin" || backend.trace[3] != "password-null" ||
		backend.trace[4] != "close-pinned-admin" {
		t.Fatalf("trace = %#v", backend.trace)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestBindsRoleACLReceiptCandidate(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	receipt := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidRoleACLReceiptCandidate(t)
	request, proofRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewPasswordNullRequestCandidate(
		selector, evidence, "postgres", receipt,
	)
	if err != nil || proofRequest.roleACLFenceSHA256 != receipt.factsSHA256 || len(request.Roles) == 0 {
		t.Fatalf("password-null request refused: %v", err)
	}
	tampered := request
	tampered.RoleACLFenceSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateRequestCandidate(tampered) == nil {
		t.Fatal("accepted zero role/ACL receipt digest")
	}
	tampered = request
	tampered.Roles = append([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRoleCandidate(nil), request.Roles...)
	tampered.Roles[0], tampered.Roles[1] = tampered.Roles[1], tampered.Roles[0]
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateRequestCandidate(tampered) == nil {
		t.Fatal("accepted non-canonical role roster")
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidRoleACLReceiptCandidate(
	t *testing.T,
) schema56PostgresRoleACLFenceReceipt {
	t.Helper()
	input := schema56PostgresRoleACLFenceValidInput(t)
	executor := schema56PostgresRoleACLFenceValidExecutor(input, nil)
	receipt, err := schema56PostgresRoleACLFenceApply(
		context.Background(), input, executor,
		schema56PostgresRoleACLFenceValidResolver(t, input, input.PreflightControlA, nil),
		schema56PostgresRoleACLFenceValidResolver(t, input, input.PreflightControlB, nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentRefusesMalformedCandidate(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewRequestCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate,
		selector, evidence, schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMarshalRequestCandidate(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range [][]byte{
		append(append([]byte(nil), raw...), '\n'),
		[]byte(`{"schema":"w2cpay.schema56-controller-host-agent.v1"}`),
	} {
		if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodeRequestCandidate(candidate); err == nil {
			t.Fatalf("accepted malformed request %q", candidate)
		}
	}
	oversizeHeader := make([]byte, 4)
	binary.BigEndian.PutUint32(oversizeHeader, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMaximumFrameCandidate+1)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go func() { _, _ = right.Write(oversizeHeader) }()
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(left); err == nil {
		t.Fatal("accepted oversized frame")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentBindsResponseCandidate(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	dial := func(ctx context.Context) (net.Conn, error) {
		client, service := net.Pipe()
		go func() {
			defer service.Close()
			_, _ = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(service)
			response := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate{
				Schema:        schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSchemaCandidate,
				Operation:     schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate,
				RequestID:     "0000000000000000000000000000000000000000000000000000000000000000",
				RequestSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
				Refused:       true,
			}
			raw, _ := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMarshalResponseCandidate(response)
			_ = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFrameCandidate(service, raw)
		}()
		return client, nil
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate(dial)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.fenceExactCredentialSet(context.Background(), selector, evidence); err == nil {
		t.Fatal("accepted response bound to a different request")
	}
}
