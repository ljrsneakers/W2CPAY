package migration

import (
	"context"
	"crypto/sha256"
	"errors"
)

var errSchema56PostgresAdminPlaneStopChain = errors.New(
	"schema56 PostgreSQL admin-plane stop chain is unresolved",
)

// schema56PostgresAdminPlaneStopChainCandidate is the only non-test path that
// assembles stopped evidence. It owns typed dependencies but no raw pool,
// migration descriptor, re-admission operation, LOGIN, GRANT, or production
// authority. run has one fixed order and derives every later receipt input
// from the prior stage rather than accepting prebuilt receipts.
type schema56PostgresAdminPlaneStopChainCandidate struct {
	controlPlane *schema56PostgresControlPlane
	target       postgresControlSessionIdentity
	classifier   *schema56PostgresAdminPlaneAuthorityClassifierCandidate
	provider     *schema56PostgresExternalAdminPlaneProviderCandidate
	stageSource  schema56PostgresAdminPlaneStopChainStageSource
}

type schema56PostgresAdminPlaneStopChainDependencies struct {
	controlPlane *schema56PostgresControlPlane
}

type schema56PostgresAdminPlaneStopChainStageSource interface {
	connection(
		context.Context,
		*schema56PostgresControlPlane,
	) (schema56DatabaseConnectionFencePostgresDependenciesCandidate, error)
	clusterAdmission(
		context.Context,
		*schema56PostgresControlPlane,
		schema56DatabaseConnectionFenceReceipt,
	) (schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate, error)
	clusterDrain(
		context.Context,
		*schema56PostgresControlPlane,
		schema56PostgresClusterAdmissionFenceReceipt,
	) (schema56PostgresClusterBackendDrainPostgresDependenciesCandidate, error)
	preRoleSchema55Audit(
		context.Context,
		*schema56PostgresControlPlane,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresClusterBackendDrainReceipt,
	) (schema56PostgresAdminPlanePreRoleSchema55AuditEvidence, error)
	roleACL(
		context.Context,
		*schema56PostgresControlPlane,
		schema56DatabaseConnectionFenceReceipt,
		schema56PostgresClusterAdmissionFenceReceipt,
		schema56PostgresClusterBackendDrainReceipt,
		schema56PostgresAdminPlaneAuthorityClassifierReceipt,
	) (schema56PostgresRoleACLFencePostgresDependenciesCandidate, error)
}

// schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate is the fixed
// production-source candidate composer. It is stateless and can only derive
// each phase from the live phase context, the owned control plane and the exact
// known-committed receipt chain.
type schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate struct{}

func (schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate) connection(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
) (schema56DatabaseConnectionFencePostgresDependenciesCandidate, error) {
	return newSchema56DatabaseConnectionFencePostgresDependenciesCandidate(ctx, plane)
}

func (schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate) clusterAdmission(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	receipt schema56DatabaseConnectionFenceReceipt,
) (schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate, error) {
	return newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate(
		ctx,
		plane,
		receipt,
	)
}

func (schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate) clusterDrain(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	receipt schema56PostgresClusterAdmissionFenceReceipt,
) (schema56PostgresClusterBackendDrainPostgresDependenciesCandidate, error) {
	return newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate(
		ctx,
		plane,
		receipt,
	)
}

func (schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate) preRoleSchema55Audit(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	drain schema56PostgresClusterBackendDrainReceipt,
) (schema56PostgresAdminPlanePreRoleSchema55AuditEvidence, error) {
	return schema56PostgresAdminPlaneCapturePreRoleSchema55Audit(
		ctx, plane, selector, lease, drain,
	)
}

func (schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate) roleACL(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	connection schema56DatabaseConnectionFenceReceipt,
	cluster schema56PostgresClusterAdmissionFenceReceipt,
	drain schema56PostgresClusterBackendDrainReceipt,
	classifier schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) (schema56PostgresRoleACLFencePostgresDependenciesCandidate, error) {
	return newSchema56PostgresRoleACLFencePostgresDependenciesCandidate(
		ctx,
		plane,
		connection,
		cluster,
		drain,
		classifier,
	)
}

func newSchema56PostgresAdminPlaneStopChainCandidate(
	dependencies schema56PostgresAdminPlaneStopChainDependencies,
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
) (*schema56PostgresAdminPlaneStopChainCandidate, error) {
	pinnedExecutor, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(dependencies.controlPlane)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneStopChain
	}
	classifier, err := newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(pinnedExecutor)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneStopChain
	}
	for _, dependency := range []any{dependencies.controlPlane, provider} {
		if schema56PostgresExternalAdminPlaneNilInterface(dependency) {
			return nil, errSchema56PostgresAdminPlaneStopChain
		}
	}
	if provider.credentialHBA == nil {
		return nil, errSchema56PostgresAdminPlaneStopChain
	}
	dependencies.controlPlane.mu.RLock()
	boundOuter, outerExists := dependencies.controlPlane.identities.identity(postgresControlSessionOuterOperationLock)
	boundDriver, driverExists := dependencies.controlPlane.identities.identity(postgresControlSessionMigrationDriver)
	target := dependencies.controlPlane.target
	closed := dependencies.controlPlane.closed
	dependencies.controlPlane.mu.RUnlock()
	if closed || !outerExists || !driverExists ||
		boundOuter.Name != postgresControlSessionOuterOperationLock ||
		boundDriver.Name != postgresControlSessionMigrationDriver ||
		target.DatabaseOID == 0 || target.DatabaseName == "" ||
		target.ClusterSystemIdentifier == "" ||
		boundOuter.DatabaseOID != target.DatabaseOID ||
		boundOuter.DatabaseName != target.DatabaseName ||
		boundOuter.ClusterSystemIdentifier != target.ClusterSystemIdentifier ||
		boundDriver.DatabaseOID != target.DatabaseOID ||
		boundDriver.DatabaseName != target.DatabaseName ||
		boundDriver.ClusterSystemIdentifier != target.ClusterSystemIdentifier {
		return nil, errSchema56PostgresAdminPlaneStopChain
	}
	chain := &schema56PostgresAdminPlaneStopChainCandidate{
		controlPlane: dependencies.controlPlane,
		target:       target,
		classifier:   classifier,
		provider:     provider,
		stageSource:  schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate{},
	}
	return chain, nil
}

func (chain *schema56PostgresAdminPlaneStopChainCandidate) run(
	ctx context.Context,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	credentialHBA schema56PostgresExternalAdminPlaneCredentialHBAReceipt,
) (schema56PostgresAdminPlaneStoppedEvidence, error) {
	if chain == nil || ctx == nil || ctx.Err() != nil || chain.controlPlane == nil ||
		chain.stageSource == nil ||
		lease.phase != schema56PostgresAdminPlaneChanging ||
		!lease.admissionClosed || lease.renewalSequence == 0 ||
		lease.factsSHA256 != schema56PostgresExternalAdminPlaneLeaseEvidenceSHA256(lease) ||
		lease.targetDatabaseOID != chain.target.DatabaseOID ||
		lease.targetDatabaseName != chain.target.DatabaseName ||
		lease.clusterSystemID != chain.target.ClusterSystemIdentifier ||
		schema56PostgresExternalAdminPlaneValidateCredentialHBAReceipt(lease, credentialHBA) != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	attestor, ok := chain.provider.root.(schema56PostgresExternalAdminPlaneHostPinnedAdminChangeLeaseCandidate)
	if !ok || credentialHBA.adminControlSession == (postgresControlSessionIdentity{}) ||
		credentialHBA.adminSessionSHA256 == ([sha256.Size]byte{}) {
		return schema56PostgresAdminPlaneStoppedEvidence{}, errSchema56PostgresAdminPlaneStopChain
	}
	hostAdmin := schema56PostgresClusterBackendDrainHostAdminContextCandidate{
		identity: credentialHBA.adminControlSession,
		digest:   credentialHBA.adminSessionSHA256,
		attest: func(attestContext context.Context) (postgresControlSessionIdentity, error) {
			identity, err := attestor.pinnedAdminSessionIdentityCandidate(attestContext, chain.provider.selector, lease)
			if err != nil || identity != credentialHBA.adminControlSession ||
				schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity) != credentialHBA.adminSessionSHA256 {
				return postgresControlSessionIdentity{}, errSchema56PostgresAdminPlaneStopChain
			}
			return identity, nil
		},
	}
	drainContext := context.WithValue(ctx, schema56PostgresClusterBackendDrainHostAdminContextKeyCandidate{}, hostAdmin)

	connectionDependencies, err := chain.stageSource.connection(ctx, chain.controlPlane)
	if err != nil ||
		connectionDependencies.input.TargetDatabaseOID != chain.target.DatabaseOID ||
		connectionDependencies.input.TargetDatabaseName != chain.target.DatabaseName ||
		connectionDependencies.input.ClusterSystemIdentifier != chain.target.ClusterSystemIdentifier {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	connectionReceipt, err := schema56DatabaseConnectionFenceApply(
		ctx,
		connectionDependencies.input,
		connectionDependencies.executor,
		connectionDependencies.resolverA,
		connectionDependencies.resolverB,
	)
	if err != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}

	clusterDependencies, err := chain.stageSource.clusterAdmission(
		ctx,
		chain.controlPlane,
		connectionReceipt,
	)
	if err != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	clusterReceipt, err := schema56PostgresClusterAdmissionFenceApply(
		ctx,
		clusterDependencies.input,
		clusterDependencies.executor,
		clusterDependencies.resolverA,
		clusterDependencies.resolverK,
	)
	if err != nil || schema56PostgresClusterAdmissionFenceRowsHash(
		clusterReceipt.finalRoster,
	) != lease.exactRosterSHA256 {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}

	clusterDrainDependencies, err := chain.stageSource.clusterDrain(
		drainContext,
		chain.controlPlane,
		clusterReceipt,
	)
	if err != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	clusterDrainReceipt, err := schema56PostgresClusterBackendDrainApply(
		ctx,
		clusterDrainDependencies.input,
		clusterDrainDependencies.executor,
	)
	if err != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	if chain.classifier == nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	classifierReceipt, err := chain.classifier.classify(
		ctx,
		lease,
		connectionReceipt,
		clusterReceipt,
		clusterDrainReceipt,
	)
	if err != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	preRoleAudit, err := chain.stageSource.preRoleSchema55Audit(
		ctx,
		chain.controlPlane,
		chain.provider.selector,
		lease,
		clusterDrainReceipt,
	)
	if err != nil || schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidence(
		preRoleAudit,
		chain.provider.selector,
		lease,
		clusterDrainReceipt,
	) != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}

	roleDependencies, err := chain.stageSource.roleACL(
		ctx,
		chain.controlPlane,
		connectionReceipt,
		clusterReceipt,
		clusterDrainReceipt,
		classifierReceipt,
	)
	if err != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	roleReceipt, err := schema56PostgresRoleACLFenceApply(
		ctx,
		roleDependencies.input,
		roleDependencies.executor,
		roleDependencies.resolverA,
		roleDependencies.resolverB,
	)
	if err != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	passwordNullRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		chain.provider.selector, "", roleReceipt,
	)
	if err != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{}, errSchema56PostgresAdminPlaneStopChain
	}
	passwordNull, err := chain.provider.root.attestExactRolePasswordsNull(
		ctx, chain.provider.selector, lease, roleReceipt,
	)
	if err != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
			passwordNullRequest, passwordNull,
		) != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{}, errSchema56PostgresAdminPlaneStopChain
	}

	evidence := schema56PostgresAdminPlaneStoppedEvidence{
		connectionFence:      connectionReceipt,
		clusterFence:         clusterReceipt,
		clusterDrain:         clusterDrainReceipt,
		preRoleSchema55Audit: preRoleAudit,
		roleACLFence:         roleReceipt,
		passwordNullRequest:  passwordNullRequest,
		passwordNull:         passwordNull,
	}
	if schema56PostgresAdminPlaneValidateStoppedEvidence(evidence) != nil {
		return schema56PostgresAdminPlaneStoppedEvidence{},
			errSchema56PostgresAdminPlaneStopChain
	}
	return evidence, nil
}
