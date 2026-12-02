package migration

import (
	"context"
	"crypto/sha256"
	"time"
)

func schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(
	selector schema56PostgresExternalAdminPlaneSelector,
) postgresControlSessionIdentity {
	return postgresControlSessionIdentity{
		Name:                    schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
		PID:                     560056,
		BackendStart:            time.Unix(1_788_000_000, 560056).UTC(),
		ApplicationName:         "w2cpay/schema56-host-agent-credential-candidate",
		SessionUser:             "postgres",
		CurrentUser:             "postgres",
		DatabaseOID:             selector.targetDatabaseOID,
		DatabaseName:            selector.targetDatabaseName,
		ClusterSystemIdentifier: selector.clusterSystemID,
	}
}

func schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate {
	roles, roleSetSHA256, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request)
	if err != nil {
		panic(err)
	}
	adminRole := request.expectedAdminRole
	if adminRole == "" {
		adminRole = "postgres"
	}
	attestation := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{
		selectorSHA256:     schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(request.selector),
		clusterSystemID:    request.selector.clusterSystemID,
		targetDatabaseOID:  request.selector.targetDatabaseOID,
		targetDatabaseName: request.selector.targetDatabaseName,
		adminRole:          adminRole,
		roleACLFenceSHA256: request.roleACLFenceSHA256,
		roleSetSHA256:      roleSetSHA256,
		roleCount:          uint32(len(roles)),
	}
	attestation.factsSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationSHA256Candidate(attestation)
	return attestation
}

func (lease *schema56PostgresExternalAdminPlaneHostChangeLeaseFake) attestRolePasswordsNullCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	lease.coordinator.appendTrace("password-null-attested")
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}

func (lease *schema56PostgresExternalAdminPlaneHostChangeLeaseFake) pinnedAdminSessionIdentityCandidate(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	lease.coordinator.appendTrace("pinned-admin-attested")
	return schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector), nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) attestRolePasswordsNullCandidate(
	_ context.Context,
	_ [sha256.Size]byte,
	_ schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	host.append("attest-password-null")
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}

func (*schema56PostgresExternalAdminPlaneProtocolControllerGuardedHostActuatorPGFake) attestRolePasswordsNullCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}

func (*schema56PostgresExternalAdminPlaneProtocolControllerOwnedHostActuatorFake) attestRolePasswordsNullCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) attestExactRolePasswordsNull(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	roleACL schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleACL,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	return root.attestRolePasswordsNullCandidate(ctx, evidence, request)
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	root.mu.Lock()
	defer root.mu.Unlock()
	root.trace = append(root.trace, "password-null-attested")
	if ctx == nil || ctx.Err() != nil || !root.activeChange || root.changeLifetime == nil ||
		evidence.lifetime != root.changeLifetime || !evidence.lifetime.isOpen() {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolChangeSessionFake) attestRolePasswordsNullCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	fake.transport.appendTrace("password-null-attestation")
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}

func (schema56PostgresExternalAdminPlaneRootValueFake) attestExactRolePasswordsNull(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	roleACL schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleACL,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}

func (*schema56PostgresExternalAdminPlaneRuntimeAuthorityFake) attestExactRolePasswordsNull(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	roleACL schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleACL,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}

func (*schema56PostgresExternalAdminPlaneRuntimeAuthorityFake) attestRolePasswordsNullCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(request), nil
}
