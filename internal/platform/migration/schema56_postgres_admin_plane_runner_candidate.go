package migration

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
)

var errSchema56PostgresAdminPlaneRunnerCandidate = errors.New(
	"schema56 PostgreSQL admin-plane runner candidate refused",
)

type schema56PostgresAdminPlaneRunnerCandidate struct {
	runner   *Runner
	provider *schema56PostgresExternalAdminPlaneProviderCandidate
	spent    atomic.Bool
}

type schema56PostgresAdminPlaneRunnerPreflight struct {
	mu sync.Mutex

	provider *schema56PostgresExternalAdminPlaneProviderCandidate
	selector schema56PostgresExternalAdminPlaneSelector
	lease    schema56PostgresExternalAdminPlaneLeaseEvidence
	stopped  schema56PostgresExternallyLeasedStoppedReceipt
	manifest schema56PostgresAdminPlaneCrashManifest
	pre      *schema56PostgresAdminPlanePreMarkerCoordinator
	post     *schema56PostgresAdminPlanePostMarkerCoordinator
	verifier *schema56PostgresAdminPlaneRunnerPhaseVerifier

	prepared bool
	closed   bool
	record   schema56PostgresAdminPlaneCrashRecord
	resolver *schema56PostgresAdminPlaneForwardMarkerResolver
}

var _ targetForwardPreflight = (*schema56PostgresAdminPlaneRunnerPreflight)(nil)
var _ targetForwardCommittedMarkerResolver = (*schema56PostgresAdminPlaneRunnerPreflight)(nil)

func newSchema56PostgresAdminPlaneRunnerCandidate(
	runner *Runner,
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
) (*schema56PostgresAdminPlaneRunnerCandidate, error) {
	if runner == nil || runner.instance == nil || runner.database == nil ||
		runner.forwardDriver == nil || runner.forwardDriver.Driver == nil ||
		provider == nil || provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		IsCompiledCandidateTarget(schema56PreflightTarget) || ReleaseSchemaMax != 54 {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil || verifyCandidateMigrationSource(runner.migrationsDirectory, descriptor) != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return &schema56PostgresAdminPlaneRunnerCandidate{runner: runner, provider: provider}, nil
}

func (candidate *schema56PostgresAdminPlaneRunnerCandidate) run(
	ctx context.Context,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if candidate == nil || candidate.runner == nil || candidate.provider == nil ||
		ctx == nil || ctx.Err() != nil || !candidate.spent.CompareAndSwap(false, true) ||
		IsCompiledCandidateTarget(schema56PreflightTarget) || ReleaseSchemaMax != 54 {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	var final schema56PostgresAdminPlaneCrashRecord
	_, err = candidate.provider.changeToStoppedAndThen(
		ctx,
		func(
			continuationContext context.Context,
			selector schema56PostgresExternalAdminPlaneSelector,
			lease schema56PostgresExternalAdminPlaneLeaseEvidence,
			stopped schema56PostgresExternallyLeasedStoppedReceipt,
		) error {
			preflight, openErr := newSchema56PostgresAdminPlaneRunnerPreflight(
				candidate.provider, selector, lease, stopped,
			)
			if openErr != nil {
				return errSchema56PostgresAdminPlaneRunnerCandidate
			}
			defer preflight.Close()
			if runErr := candidate.runner.runUnregisteredStoppedSafeCandidate(
				continuationContext, descriptor, preflight,
			); runErr != nil {
				return errSchema56PostgresAdminPlaneRunnerCandidate
			}
			final, openErr = preflight.currentRecord()
			if openErr != nil || final.phase != schema56PostgresAdminPlaneDurableClean56 ||
				!lease.lifetime.isOpen() {
				return errSchema56PostgresAdminPlaneRunnerCandidate
			}
			return nil
		},
	)
	if err != nil || schema56PostgresAdminPlaneValidateCrashRecord(
		final, mustSchema56PostgresAdminPlaneApprovedCrashManifest(),
	) != nil || final.phase != schema56PostgresAdminPlaneDurableClean56 {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return final, nil
}

func newSchema56PostgresAdminPlaneRunnerPreflight(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
) (*schema56PostgresAdminPlaneRunnerPreflight, error) {
	if provider == nil || provider.selector != selector ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		!lease.lifetime.isOpen() {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	pre, err := newSchema56PostgresAdminPlanePreMarkerCoordinator(provider)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	post, err := newSchema56PostgresAdminPlanePostMarkerCoordinatorUnderLease(
		provider, lease, stopped,
	)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	verifier, err := newSchema56PostgresAdminPlaneRunnerPhaseVerifier(
		provider, lease, stopped, post,
	)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return &schema56PostgresAdminPlaneRunnerPreflight{
		provider: provider, selector: selector, lease: lease, stopped: stopped,
		manifest: manifest, pre: pre, post: post, verifier: verifier,
	}, nil
}

func (preflight *schema56PostgresAdminPlaneRunnerPreflight) Open(
	string,
) (targetForwardPreflight, error) {
	return nil, errSchema56PostgresAdminPlaneRunnerCandidate
}

func (preflight *schema56PostgresAdminPlaneRunnerPreflight) Close() error {
	if preflight == nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight.mu.Lock()
	preflight.closed = true
	preflight.mu.Unlock()
	return nil
}

func (preflight *schema56PostgresAdminPlaneRunnerPreflight) Prepare(
	ctx context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	if preflight == nil || ctx == nil || ctx.Err() != nil ||
		input.Current != 55 || input.Target != 56 || input.Authorized != 56 || !input.Candidate ||
		!preflight.lease.lifetime.isOpen() {
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight.mu.Lock()
	if preflight.closed || preflight.prepared {
		preflight.mu.Unlock()
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight.prepared = true
	preflight.mu.Unlock()
	record, err := preflight.pre.bootstrapStopped55UnderLease(
		ctx, preflight.selector, preflight.lease, preflight.stopped,
	)
	if err != nil {
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	resolver, err := newSchema56PostgresAdminPlaneForwardMarkerResolver(
		preflight.post, preflight.manifest, record,
	)
	if err != nil {
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight.mu.Lock()
	preflight.record = record
	preflight.resolver = resolver
	preflight.mu.Unlock()
	return forwardStopReceipt{
		Current: 55, Target: 56,
		StopStateSHA256: record.stopStateSHA256,
		CatalogSHA256:   record.catalogSHA256,
		BusinessSHA256:  record.businessSHA256,
	}, nil
}

func (preflight *schema56PostgresAdminPlaneRunnerPreflight) VerifyCommittedStop(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	if preflight == nil || ctx == nil || ctx.Err() != nil ||
		receipt.Current != 55 || receipt.Target != 56 ||
		!preflight.lease.lifetime.isOpen() {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight.mu.Lock()
	if preflight.closed || !preflight.prepared || preflight.resolver == nil {
		preflight.mu.Unlock()
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	record := preflight.record
	preflight.mu.Unlock()
	if receipt.StopStateSHA256 != record.stopStateSHA256 ||
		receipt.CatalogSHA256 != record.catalogSHA256 ||
		receipt.BusinessSHA256 != record.businessSHA256 {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	switch phase {
	case forwardPreflightBeforeDirtyMarker:
		return preflight.verifier.verifyStopped55(ctx, record)
	case forwardPreflightBeforeCleanMarker:
		current, err := preflight.resolver.currentRecord()
		if err != nil || current.phase != schema56PostgresAdminPlaneDurableDirty56 {
			return errSchema56PostgresAdminPlaneRunnerCandidate
		}
		return preflight.verifier.verifyTarget56(ctx, current)
	default:
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
}

func (preflight *schema56PostgresAdminPlaneRunnerPreflight) ResolveCommittedMarker(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardCommittedMarkerPhase,
) error {
	if preflight == nil || ctx == nil || ctx.Err() != nil || !preflight.lease.lifetime.isOpen() {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight.mu.Lock()
	resolver := preflight.resolver
	closed := preflight.closed
	preflight.mu.Unlock()
	if closed || resolver == nil || resolver.ResolveCommittedMarker(ctx, receipt, phase) != nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	record, err := resolver.currentRecord()
	if err != nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight.mu.Lock()
	preflight.record = record
	preflight.mu.Unlock()
	return nil
}

func (preflight *schema56PostgresAdminPlaneRunnerPreflight) currentRecord() (
	schema56PostgresAdminPlaneCrashRecord,
	error,
) {
	if preflight == nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight.mu.Lock()
	defer preflight.mu.Unlock()
	if schema56PostgresAdminPlaneValidateCrashRecord(preflight.record, preflight.manifest) != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return preflight.record, nil
}

func schema56PostgresAdminPlaneUnregisteredDescriptor() (candidateTargetDescriptor, error) {
	source, exists := compiledCandidateMigrationSource(schema56PreflightTarget)
	if !exists {
		return candidateTargetDescriptor{}, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	descriptor := candidateTargetDescriptor{
		Target: 56, RequiredBase: 55, Mode: candidateTargetStoppedSafe,
		Factory:    schema56PostgresAdminPlaneUnregisteredFactory,
		UpFilename: source.UpFilename, UpSHA256: source.UpSHA256,
	}
	if validateCandidateTargetDescriptor(56, descriptor) != nil ||
		IsCompiledCandidateTarget(56) {
		return candidateTargetDescriptor{}, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return descriptor, nil
}

func schema56PostgresAdminPlaneUnregisteredFactory(
	*sql.DB,
) (targetForwardPreflight, error) {
	return nil, errSchema56PostgresAdminPlaneRunnerCandidate
}

func (runner *Runner) runUnregisteredStoppedSafeCandidate(
	ctx context.Context,
	descriptor candidateTargetDescriptor,
	preflight targetForwardPreflight,
) error {
	if runner == nil || runner.forwardDriver == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(preflight) ||
		descriptor.Target != schema56PreflightTarget ||
		descriptor.RequiredBase != schema56PreflightCurrent ||
		descriptor.Mode != candidateTargetStoppedSafe ||
		validateCandidateTargetDescriptor(descriptor.Target, descriptor) != nil ||
		IsCompiledCandidateTarget(descriptor.Target) {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	driver := runner.forwardDriver
	driver.policyMu.Lock()
	if driver.active != nil {
		driver.policyMu.Unlock()
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	if _, exists := driver.preflights[descriptor.Target]; exists {
		driver.policyMu.Unlock()
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	if driver.preflights == nil {
		driver.preflights = make(map[uint]targetForwardPreflight)
	}
	driver.preflights[descriptor.Target] = preflight
	driver.policyMu.Unlock()
	defer func() {
		driver.policyMu.Lock()
		if driver.preflights[descriptor.Target] == preflight {
			delete(driver.preflights, descriptor.Target)
		}
		driver.policyMu.Unlock()
	}()
	return runner.migrateForwardContext(ctx, forwardPolicy{
		target: descriptor.Target, maximum: descriptor.Target,
		candidate: true, authorized: descriptor.Target, descriptor: descriptor,
	})
}

func mustSchema56PostgresAdminPlaneApprovedCrashManifest() schema56PostgresAdminPlaneCrashManifest {
	manifest, _ := schema56PostgresAdminPlaneApprovedCrashManifest()
	return manifest
}
