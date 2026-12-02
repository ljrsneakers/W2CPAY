package migration

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
)

var errSchema56PostgresExternalAdminPlaneProvider = errors.New(
	"schema56 PostgreSQL external admin-plane provider composition is unresolved",
)

// schema56PostgresExternalAdminPlaneRoot is one indivisible external trust
// root. The same pointer must hold the exclusive lease, fence every recognized
// administrator and ACL-writer credential, close/reload host admission, and
// issue every callback-scoped crash-recovery owner epoch.
// No PostgreSQL-local implementation can satisfy this production boundary.
type schema56PostgresExternalAdminPlaneRoot interface {
	schema56PostgresExternalAdminPlaneAuthority
	schema56PostgresExternalAdminPlaneCredentialFencer
	schema56PostgresExternalAdminPlaneHBAFencer
	schema56PostgresExternalAdminPlanePasswordNullAttestorCandidate
	schema56PostgresExternalAdminPlaneCrashOwnerAuthority
}

type schema56PostgresExternalAdminPlanePasswordNullAttestorCandidate interface {
	attestExactRolePasswordsNull(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresRoleACLFenceReceipt,
	) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error)
}

// schema56PostgresExternalAdminPlaneProviderCandidate is an unregistered
// single-root composition. It owns the local one-way generation and exact stop
// chain. Callers can neither replace the root nor inject a prebuilt chain,
// credential executor, callback, plan, SQL, receipt, LOGIN, GRANT, migration,
// or re-admission operation.
type schema56PostgresExternalAdminPlaneProviderCandidate struct {
	selector      schema56PostgresExternalAdminPlaneSelector
	root          schema56PostgresExternalAdminPlaneRoot
	credentialHBA *schema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate
	serialization *schema56PostgresAdminPlaneSerializationCandidate
	chain         *schema56PostgresAdminPlaneStopChainCandidate
	spent         atomic.Uint32
}

func newSchema56PostgresExternalAdminPlaneProviderCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	root schema56PostgresExternalAdminPlaneRoot,
	dependencies schema56PostgresAdminPlaneStopChainDependencies,
) (*schema56PostgresExternalAdminPlaneProviderCandidate, error) {
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(root) ||
		reflect.ValueOf(root).Kind() != reflect.Pointer {
		return nil, errSchema56PostgresExternalAdminPlaneProvider
	}
	credentialHBA, err := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(
		root,
		root,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProvider
	}
	serialization, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProvider
	}
	provider := &schema56PostgresExternalAdminPlaneProviderCandidate{
		selector:      selector,
		root:          root,
		credentialHBA: credentialHBA,
		serialization: serialization,
	}
	chain, err := newSchema56PostgresAdminPlaneStopChainCandidate(dependencies, provider)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProvider
	}
	provider.chain = chain
	return provider, nil
}

func (provider *schema56PostgresExternalAdminPlaneProviderCandidate) changeToStopped(
	ctx context.Context,
) (schema56PostgresExternallyLeasedStoppedReceipt, error) {
	if provider == nil || provider.serialization == nil || provider.chain == nil ||
		provider.chain.provider != provider ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		provider.credentialHBA == nil ||
		provider.credentialHBA.credentialFencer != provider.root ||
		provider.credentialHBA.hbaFencer != provider.root {
		return schema56PostgresExternallyLeasedStoppedReceipt{},
			errSchema56PostgresExternalAdminPlaneProvider
	}
	if !provider.spent.CompareAndSwap(0, 1) {
		return schema56PostgresExternallyLeasedStoppedReceipt{},
			errSchema56PostgresExternalAdminPlaneProvider
	}
	receipt, err := provider.serialization.changeToStoppedWithExternalProvider(ctx, provider)
	if err != nil {
		return schema56PostgresExternallyLeasedStoppedReceipt{}, err
	}
	return receipt, nil
}

func (provider *schema56PostgresExternalAdminPlaneProviderCandidate) changeToStoppedAndThen(
	ctx context.Context,
	continuation schema56PostgresExternalAdminPlaneStoppedContinuation,
) (schema56PostgresExternallyLeasedStoppedReceipt, error) {
	if provider == nil || provider.serialization == nil || provider.chain == nil ||
		provider.chain.provider != provider ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		provider.credentialHBA == nil ||
		provider.credentialHBA.credentialFencer != provider.root ||
		provider.credentialHBA.hbaFencer != provider.root || continuation == nil {
		return schema56PostgresExternallyLeasedStoppedReceipt{},
			errSchema56PostgresExternalAdminPlaneProvider
	}
	if !provider.spent.CompareAndSwap(0, 1) {
		return schema56PostgresExternallyLeasedStoppedReceipt{},
			errSchema56PostgresExternalAdminPlaneProvider
	}
	receipt, err := provider.serialization.changeToStoppedWithExternalProviderAndThen(
		ctx,
		provider,
		continuation,
	)
	if err != nil {
		return schema56PostgresExternallyLeasedStoppedReceipt{}, err
	}
	return receipt, nil
}
