package migration

import (
	"context"
	"errors"
	"sync"
)

var errSchema56PostgresAdminPlaneRunnerPhaseVerifier = errors.New(
	"schema56 PostgreSQL admin-plane runner phase verification refused",
)

type schema56PostgresAdminPlaneRunnerPhaseVerifier struct {
	provider *schema56PostgresExternalAdminPlaneProviderCandidate
	selector schema56PostgresExternalAdminPlaneSelector
	lease    schema56PostgresExternalAdminPlaneLeaseEvidence
	stopped  schema56PostgresExternallyLeasedStoppedReceipt
	manifest schema56PostgresAdminPlaneCrashManifest
	pinned   *schema56PostgresAdminPlaneAuthorityPinnedExecutor
	post     *schema56PostgresAdminPlanePostMarkerCoordinator

	mu            sync.Mutex
	stoppedChecks uint32
	targetChecks  uint32
}

func newSchema56PostgresAdminPlaneRunnerPhaseVerifier(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	post *schema56PostgresAdminPlanePostMarkerCoordinator,
) (*schema56PostgresAdminPlaneRunnerPhaseVerifier, error) {
	if provider == nil || provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(provider.selector, lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		!lease.lifetime.isOpen() || post == nil || post.provider != provider {
		return nil, errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	pinned, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(
		provider.chain.controlPlane,
	)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	return &schema56PostgresAdminPlaneRunnerPhaseVerifier{
		provider: provider, selector: provider.selector, lease: lease,
		stopped: stopped, manifest: manifest, pinned: pinned, post: post,
	}, nil
}

func (verifier *schema56PostgresAdminPlaneRunnerPhaseVerifier) verifyStopped55(
	ctx context.Context,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if verifier == nil || verifier.provider == nil || ctx == nil || ctx.Err() != nil ||
		verifier.provider.selector != verifier.selector ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(verifier.selector, verifier.lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(verifier.stopped) != nil ||
		!verifier.lease.lifetime.isOpen() ||
		schema56PostgresAdminPlaneValidateCrashRecord(record, verifier.manifest) != nil ||
		record.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		record.key.stoppedReceiptSHA256 != verifier.stopped.factsSHA256 {
		return errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	verifier.mu.Lock()
	verifier.stoppedChecks++
	checks := verifier.stoppedChecks
	verifier.mu.Unlock()
	if checks != 1 {
		return errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	if schema56PostgresAdminPlaneVerifyFreshStopped55(
		ctx, verifier.pinned, verifier.selector, verifier.lease,
		verifier.stopped, verifier.manifest, record,
	) != nil {
		return errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	return nil
}

func (verifier *schema56PostgresAdminPlaneRunnerPhaseVerifier) verifyTarget56(
	ctx context.Context,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if verifier == nil || verifier.provider == nil || verifier.pinned == nil || verifier.post == nil ||
		ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(verifier.selector, verifier.lease) != nil ||
		!verifier.lease.lifetime.isOpen() ||
		schema56PostgresAdminPlaneValidateCrashRecord(record, verifier.manifest) != nil ||
		record.phase != schema56PostgresAdminPlaneDurableDirty56 {
		return errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	verifier.mu.Lock()
	verifier.targetChecks++
	checks := verifier.targetChecks
	verifier.mu.Unlock()
	if checks != 1 {
		return errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	if verifier.post.verifyTarget56BeforeClean(ctx, record) != nil ||
		!verifier.lease.lifetime.isOpen() {
		return errSchema56PostgresAdminPlaneRunnerPhaseVerifier
	}
	return nil
}
