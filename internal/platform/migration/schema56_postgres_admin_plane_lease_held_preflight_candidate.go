package migration

import (
	"context"
	"errors"
	"sync"
	"time"
)

var errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate = errors.New(
	"schema56 PostgreSQL admin-plane lease-held preflight candidate refused",
)

type schema56PostgresAdminPlaneLeaseHeldInnerCandidate interface {
	targetForwardPreflight
	targetForwardCommittedMarkerResolver
	currentRecord() (schema56PostgresAdminPlaneCrashRecord, error)
}

type schema56PostgresAdminPlaneLeaseHeldInnerOpenerCandidate func(
	*schema56PostgresExternalAdminPlaneProviderCandidate,
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresExternalAdminPlaneLeaseEvidence,
	schema56PostgresExternallyLeasedStoppedReceipt,
) (schema56PostgresAdminPlaneLeaseHeldInnerCandidate, error)

// schema56PostgresAdminPlaneLeaseHeldPreflightCandidate starts the destructive
// stop transition during Prepare, then parks the external lease continuation
// until the clean marker has been durably resolved. It never releases a lease
// merely because Prepare returned. Close before clean resolution cancels the
// continuation and reports a fail-stopped result.
//
// The provider is already bound to one exact five-session control plane. A
// later lazy composer may construct that provider inside Prepare, but no
// descriptor or normal Runner path references this candidate.
type schema56PostgresAdminPlaneLeaseHeldPreflightCandidate struct {
	runContext context.Context
	provider   *schema56PostgresExternalAdminPlaneProviderCandidate
	openInner  schema56PostgresAdminPlaneLeaseHeldInnerOpenerCandidate

	mu               sync.Mutex
	started          bool
	closed           bool
	finalized        bool
	inner            schema56PostgresAdminPlaneLeaseHeldInnerCandidate
	lease            *schema56PostgresExternalAdminPlaneLeaseLifetime
	callbackStopped  schema56PostgresExternallyLeasedStoppedReceipt
	callbackSelector schema56PostgresExternalAdminPlaneSelector
	callbackLease    schema56PostgresExternalAdminPlaneLeaseEvidence
	controlSessions  []postgresControlSessionIdentity
	leaseCancel      context.CancelFunc
	resultStopped    schema56PostgresExternallyLeasedStoppedReceipt
	resultErr        error

	ready       chan forwardStopReceipt
	done        chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
	closeOnce   sync.Once
	abortOnce   sync.Once
	abortErr    error
	closeErr    error
}

var _ targetForwardPreflight = (*schema56PostgresAdminPlaneLeaseHeldPreflightCandidate)(nil)
var _ targetForwardCommittedMarkerResolver = (*schema56PostgresAdminPlaneLeaseHeldPreflightCandidate)(nil)

func newSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate(
	runContext context.Context,
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
) (*schema56PostgresAdminPlaneLeaseHeldPreflightCandidate, error) {
	return newSchema56PostgresAdminPlaneLeaseHeldPreflightWithOpenerCandidate(
		runContext,
		provider,
		func(
			provider *schema56PostgresExternalAdminPlaneProviderCandidate,
			selector schema56PostgresExternalAdminPlaneSelector,
			lease schema56PostgresExternalAdminPlaneLeaseEvidence,
			stopped schema56PostgresExternallyLeasedStoppedReceipt,
		) (schema56PostgresAdminPlaneLeaseHeldInnerCandidate, error) {
			return newSchema56PostgresAdminPlaneRunnerPreflight(
				provider, selector, lease, stopped,
			)
		},
	)
}

func newSchema56PostgresAdminPlaneLeaseHeldPreflightWithOpenerCandidate(
	runContext context.Context,
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	openInner schema56PostgresAdminPlaneLeaseHeldInnerOpenerCandidate,
) (*schema56PostgresAdminPlaneLeaseHeldPreflightCandidate, error) {
	if runContext == nil || runContext.Err() != nil || provider == nil ||
		provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		openInner == nil || IsCompiledCandidateTarget(schema56PreflightTarget) ||
		ReleaseSchemaMax != 54 {
		return nil, errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	controlSessions := provider.chain.controlPlane.identities.all()
	if len(controlSessions) != 5 ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(controlSessions) != provider.selector.controlSessionsSHA256 {
		return nil, errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	return &schema56PostgresAdminPlaneLeaseHeldPreflightCandidate{
		runContext:      runContext,
		provider:        provider,
		openInner:       openInner,
		ready:           make(chan forwardStopReceipt, 1),
		done:            make(chan struct{}),
		release:         make(chan struct{}),
		controlSessions: append([]postgresControlSessionIdentity(nil), controlSessions...),
	}, nil
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) Open(
	string,
) (targetForwardPreflight, error) {
	return nil, errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) Prepare(
	ctx context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	if preflight == nil || ctx == nil || ctx.Err() != nil ||
		input.Current != 55 || input.Target != 56 || input.Authorized != 56 ||
		!input.Candidate || preflight.runContext == nil ||
		preflight.runContext.Err() != nil {
		return forwardStopReceipt{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.mu.Lock()
	if preflight.started || preflight.closed || preflight.provider == nil ||
		preflight.openInner == nil {
		preflight.mu.Unlock()
		return forwardStopReceipt{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.started = true
	leaseContext, leaseCancel := context.WithCancel(context.WithoutCancel(ctx))
	preflight.leaseCancel = leaseCancel
	preflight.mu.Unlock()

	go preflight.runLease(leaseContext, ctx, input)
	go preflight.cancelLeaseWhenRunEnds()

	select {
	case receipt := <-preflight.ready:
		preflight.mu.Lock()
		valid := !preflight.closed && preflight.inner != nil &&
			preflight.lease != nil && preflight.lease.isOpen()
		preflight.mu.Unlock()
		if !valid || validateForwardStopReceipt(receipt, 55, 56) != nil {
			preflight.abortLease()
			return forwardStopReceipt{},
				errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
		}
		return receipt, nil
	case <-preflight.done:
		return forwardStopReceipt{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	case <-ctx.Done():
		preflight.abortLease()
		return forwardStopReceipt{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	case <-preflight.runContext.Done():
		preflight.abortLease()
		return forwardStopReceipt{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) runLease(
	leaseContext context.Context,
	prepareContext context.Context,
	input forwardPreflightInput,
) {
	resultStopped, resultErr := preflight.provider.changeToStoppedAndThen(
		leaseContext,
		func(
			continuationContext context.Context,
			selector schema56PostgresExternalAdminPlaneSelector,
			lease schema56PostgresExternalAdminPlaneLeaseEvidence,
			stopped schema56PostgresExternallyLeasedStoppedReceipt,
		) error {
			inner, err := preflight.openInner(
				preflight.provider, selector, lease, stopped,
			)
			if err != nil || inner == nil || !lease.lifetime.isOpen() {
				return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
			}
			receipt, err := inner.Prepare(prepareContext, input)
			if err != nil || validateForwardStopReceipt(receipt, 55, 56) != nil ||
				!lease.lifetime.isOpen() {
				_ = inner.Close()
				return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
			}
			preflight.mu.Lock()
			if preflight.closed || preflight.inner != nil {
				preflight.mu.Unlock()
				_ = inner.Close()
				return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
			}
			preflight.inner = inner
			preflight.lease = lease.lifetime
			preflight.callbackStopped = stopped
			preflight.callbackSelector = selector
			preflight.callbackLease = lease
			preflight.mu.Unlock()
			preflight.ready <- receipt

			select {
			case <-preflight.release:
			case <-continuationContext.Done():
				return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
			}
			preflight.mu.Lock()
			finalized := preflight.finalized && !preflight.closed
			preflight.mu.Unlock()
			if !finalized || !lease.lifetime.isOpen() {
				return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
			}
			record, err := inner.currentRecord()
			if err != nil || record.phase != schema56PostgresAdminPlaneDurableClean56 {
				return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
			}
			return nil
		},
	)
	preflight.mu.Lock()
	preflight.resultStopped = resultStopped
	preflight.resultErr = resultErr
	preflight.mu.Unlock()
	close(preflight.done)
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) cancelLeaseWhenRunEnds() {
	select {
	case <-preflight.runContext.Done():
		preflight.abortLease()
	case <-preflight.done:
	}
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) VerifyCommittedStop(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	if preflight == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.mu.Lock()
	inner := preflight.inner
	lease := preflight.lease
	valid := preflight.started && !preflight.closed && !preflight.finalized &&
		inner != nil && lease != nil && lease.isOpen()
	preflight.mu.Unlock()
	if !valid || inner.VerifyCommittedStop(ctx, receipt, phase) != nil {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	return nil
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) ResolveCommittedMarker(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardCommittedMarkerPhase,
) error {
	if preflight == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.mu.Lock()
	inner := preflight.inner
	lease := preflight.lease
	valid := preflight.started && !preflight.closed && !preflight.finalized &&
		inner != nil && lease != nil && lease.isOpen()
	preflight.mu.Unlock()
	if !valid || inner.ResolveCommittedMarker(ctx, receipt, phase) != nil ||
		!lease.isOpen() {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	if phase == forwardCommittedMarkerDirty {
		return nil
	}
	if phase != forwardCommittedMarkerClean {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	record, err := inner.currentRecord()
	if err != nil || record.phase != schema56PostgresAdminPlaneDurableClean56 {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.mu.Lock()
	if preflight.closed || preflight.finalized || !lease.isOpen() {
		preflight.mu.Unlock()
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.finalized = true
	preflight.mu.Unlock()
	preflight.releaseOnce.Do(func() { close(preflight.release) })
	if !preflight.waitDone(targetForwardPreflightTimeout) {
		preflight.abortLease()
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.mu.Lock()
	resultStopped := preflight.resultStopped
	callbackStopped := preflight.callbackStopped
	resultErr := preflight.resultErr
	preflight.mu.Unlock()
	if resultErr != nil || resultStopped != callbackStopped ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(resultStopped) != nil ||
		lease.isOpen() {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	return nil
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) Close() error {
	if preflight == nil {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.closeOnce.Do(func() {
		preflight.mu.Lock()
		started := preflight.started
		finalized := preflight.finalized
		preflight.closed = true
		inner := preflight.inner
		preflight.mu.Unlock()
		if started && !finalized {
			preflight.abortLease()
		}
		if started && !preflight.waitDone(targetForwardPreflightTimeout) {
			preflight.closeErr = errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
		}
		if inner != nil && inner.Close() != nil {
			preflight.closeErr = errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
		}
		if started && !finalized {
			preflight.closeErr = errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
		}
		preflight.mu.Lock()
		abortErr := preflight.abortErr
		preflight.mu.Unlock()
		if abortErr != nil {
			preflight.closeErr = errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
		}
	})
	return preflight.closeErr
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) currentRecord() (
	schema56PostgresAdminPlaneCrashRecord,
	error,
) {
	if preflight == nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	preflight.mu.Lock()
	inner := preflight.inner
	started := preflight.started
	preflight.mu.Unlock()
	if !started || inner == nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	return inner.currentRecord()
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) abortLease() {
	if preflight == nil {
		return
	}
	preflight.abortOnce.Do(func() {
		preflight.mu.Lock()
		cancel := preflight.leaseCancel
		provider := preflight.provider
		selector := preflight.callbackSelector
		lease := preflight.callbackLease
		sessions := append([]postgresControlSessionIdentity(nil), preflight.controlSessions...)
		shouldTerminate := preflight.inner != nil && lease.lifetime != nil && lease.lifetime.isOpen()
		preflight.mu.Unlock()
		if shouldTerminate {
			terminator, ok := provider.root.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionTerminatorCandidate)
			if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) {
				preflight.mu.Lock()
				preflight.abortErr = errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
				preflight.mu.Unlock()
			} else {
				terminateContext, terminateCancel := context.WithTimeout(
					context.Background(),
					schema56PostgresExternalAdminPlaneControlSessionTerminationTimeoutCandidate,
				)
				err := terminator.terminateExactControlSessionsCandidate(
					terminateContext, selector, lease, sessions,
				)
				terminateCancel()
				if err != nil {
					preflight.mu.Lock()
					preflight.abortErr = errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
					preflight.mu.Unlock()
				}
			}
		}
		if cancel != nil {
			cancel()
		}
		preflight.releaseOnce.Do(func() { close(preflight.release) })
	})
}

func (preflight *schema56PostgresAdminPlaneLeaseHeldPreflightCandidate) waitDone(
	timeout time.Duration,
) bool {
	if preflight == nil || timeout <= 0 {
		return false
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-preflight.done:
		return true
	case <-timer.C:
		return false
	}
}
