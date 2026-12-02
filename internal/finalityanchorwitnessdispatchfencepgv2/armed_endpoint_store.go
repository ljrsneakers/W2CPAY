package finalityanchorwitnessdispatchfencepgv2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

type lockedArmedEndpointRowV2 struct {
	endpoint                         lockedEndpointRowV2
	phase, armedFenceSHA256          string
	armedFenceRaw                    []byte
	fencePrincipalBindingSHA256      string
	fenceServerCAGeneration          int64
	fenceServerCABundleSHA256        string
	fenceMappingGeneration           int64
	fenceClientCertificateSPKISHA256 string
}

func (store *armedEndpointStoreV2) BoundArmEngineV2() *finalityanchorwitnessdispatchfencev2.ArmEngineV2 {
	if store == nil {
		return nil
	}
	return store.engine
}

func (store *armedEndpointStoreV2) WithArmedCurrentEndpointForDispatch(
	ctx context.Context,
	fence finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
	permit finalityanchorwitnessdispatchfencev2.ArmedDispatchPermitV2,
	fn func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error,
) error {
	if store == nil {
		return ErrStoreInvariantV2
	}
	// This is deliberately the first executable authority check. It burns the
	// process-local gate before context, DB, provider, or callback validation.
	if err := store.engine.ConsumePermitForFenceV2(permit, fence); err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil || fn == nil || store.starter == nil || store.credentials == nil {
		return ErrStoreInvariantV2
	}
	fields, fieldsErr := fence.FieldsV2()
	fenceRaw, rawErr := fence.CanonicalCopyV2()
	fenceSHA, shaErr := fence.SHA256V2()
	selector := selectorFromFenceSpecV2(fields.FenceSpecFieldsV2)
	if fieldsErr != nil || rawErr != nil || shaErr != nil || selector.PrincipalID != store.principalID {
		return ErrStoreInvariantV2
	}

	acquisitionCtx, cancelAcquisition := context.WithTimeout(ctx, AcquisitionBudgetV2)
	defer cancelAcquisition()
	dbtx, err := store.starter.BeginTx(acquisitionCtx, pgx.TxOptions{
		IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		return ErrStoreInvariantV2
	}
	closed := false
	var lease CredentialLeaseV2
	released := false
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), CompletionBudgetV2)
		defer cancel()
		if !closed {
			_ = rollbackTransactionV2(cleanupCtx, dbtx)
		}
		if lease != nil && !released {
			_ = releaseCredentialLeaseV2(lease, cleanupCtx)
		}
	}()
	if _, err = dbtx.Exec(acquisitionCtx, configureArmedTransactionSQLV2); err != nil {
		return ErrStoreInvariantV2
	}
	arguments := selectorSQLArgumentsV2(store.principalID, store.mode, selector)
	arguments = append(arguments, fields.CurrentWitnessPolicySHA256, fenceRaw, fenceSHA)
	rows, err := dbtx.Query(acquisitionCtx, loadArmedEndpointSQLV2, arguments...)
	if err != nil {
		return ErrStoreInvariantV2
	}
	locked, err := exactArmedEndpointRowV2(rows)
	if err != nil || !locked.matchesFenceV2(selector, fields, fenceRaw, fenceSHA) {
		return ErrStoreInvariantV2
	}
	credentialSelector, err := locked.endpoint.credentialSelectorV2()
	if err != nil {
		return ErrStoreInvariantV2
	}
	manifest, err := locked.endpoint.prevalidatePublicMaterialV2()
	if err != nil {
		return ErrStoreInvariantV2
	}
	credentialCtx, cancelCredential := context.WithTimeout(acquisitionCtx, CredentialLoadBudgetV2)
	lease, err = acquireCredentialLeaseV2(store.credentials, credentialCtx, credentialSelector, fenceSHA)
	cancelCredential()
	if err != nil || lease == nil {
		return ErrStoreInvariantV2
	}
	signer, err := signerFromLeaseV2(lease)
	if err != nil {
		return ErrStoreInvariantV2
	}
	endpoint, err := locked.endpoint.protectedEndpointV2(manifest, tls.Certificate{
		Certificate: cloneDERChainV2(locked.endpoint.clientCertificateChainDER),
		PrivateKey:  signer,
	})
	if err != nil || acquisitionCtx.Err() != nil {
		return ErrStoreInvariantV2
	}
	cancelAcquisition()

	callbackErr := fn(endpoint)
	completionCtx, cancelCompletion := completionContextV2(ctx)
	defer cancelCompletion()
	releaseErr := releaseCredentialLeaseV2(lease, completionCtx)
	released = releaseErr == nil
	rollbackErr := rollbackTransactionV2(completionCtx, dbtx)
	closed = rollbackErr == nil
	if releaseErr != nil || rollbackErr != nil {
		return ErrCompletionUnknownV2
	}
	return callbackErr
}

func exactArmedEndpointRowV2(rows pgx.Rows) (lockedArmedEndpointRowV2, error) {
	defer rows.Close()
	if !rows.Next() {
		return lockedArmedEndpointRowV2{}, ErrStoreInvariantV2
	}
	var value lockedArmedEndpointRowV2
	destinations := lockedEndpointDestinationsV2(&value.endpoint)
	destinations = append(destinations,
		&value.phase, &value.armedFenceRaw, &value.armedFenceSHA256,
		&value.fencePrincipalBindingSHA256, &value.fenceServerCAGeneration,
		&value.fenceServerCABundleSHA256, &value.fenceMappingGeneration,
		&value.fenceClientCertificateSPKISHA256,
	)
	if err := rows.Scan(destinations...); err != nil || rows.Next() || rows.Err() != nil {
		return lockedArmedEndpointRowV2{}, ErrStoreInvariantV2
	}
	rows.Close()
	return value, nil
}

func (value lockedArmedEndpointRowV2) matchesFenceV2(
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	fields finalityanchorwitnessdispatchfencev2.ArmedFenceFieldsV2,
	fenceRaw []byte,
	fenceSHA string,
) bool {
	parsed, err := finalityanchorwitnessdispatchfencev2.ParseCanonicalArmedFenceV2(value.armedFenceRaw)
	parsedRaw, parsedRawErr := parsed.CanonicalCopyV2()
	parsedSHA, parsedSHAErr := parsed.SHA256V2()
	return err == nil && parsedRawErr == nil && parsedSHAErr == nil &&
		value.phase == finalityanchorwitnessdispatchfencev2.FencePhaseArmedV2 &&
		bytes.Equal(value.armedFenceRaw, fenceRaw) && bytes.Equal(parsedRaw, fenceRaw) &&
		constantStringV2(value.armedFenceSHA256, fenceSHA) && constantStringV2(parsedSHA, fenceSHA) &&
		value.endpoint.matchesSelectorV2(selector) &&
		constantStringV2(fields.CurrentWitnessPolicySHA256, value.endpoint.currentWitnessPolicySHA256) &&
		constantStringV2(value.fencePrincipalBindingSHA256, value.endpoint.currentPrincipalBindingSHA256) &&
		value.fenceServerCAGeneration == value.endpoint.serverCAGeneration &&
		constantStringV2(value.fenceServerCABundleSHA256, value.endpoint.serverCABundleSHA256) &&
		value.fenceMappingGeneration == value.endpoint.mappingGeneration &&
		constantStringV2(
			value.fenceClientCertificateSPKISHA256,
			value.endpoint.mappingClientSPKISHA256,
		)
}

func rollbackTransactionV2(ctx context.Context, transaction databaseTransactionV2) error {
	return transaction.Rollback(ctx)
}

func acquireCredentialLeaseV2(
	broker *credentialBrokerV2,
	ctx context.Context,
	locator LockedCredentialLocatorV2,
	fenceSHA256 string,
) (lease CredentialLeaseV2, err error) {
	defer func() {
		if recover() != nil {
			lease, err = nil, ErrStoreInvariantV2
		}
	}()
	ticket, issueErr := broker.issueV2(locator, fenceSHA256)
	if issueErr != nil {
		return nil, issueErr
	}
	return broker.acquireV2(ctx, ticket, locator, fenceSHA256)
}

func signerFromLeaseV2(lease CredentialLeaseV2) (signer crypto.Signer, err error) {
	defer func() {
		if recover() != nil {
			signer, err = nil, ErrStoreInvariantV2
		}
	}()
	signer = lease.SignerV2()
	if nilInterfaceV2(signer) {
		return nil, ErrStoreInvariantV2
	}
	return signer, nil
}

func releaseCredentialLeaseV2(lease CredentialLeaseV2, ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrStoreInvariantV2
		}
	}()
	return lease.ReleaseV2(ctx)
}

func nilInterfaceV2(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func completionContextV2(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(CompletionBudgetV2)
	if outerDeadline, ok := ctx.Deadline(); ok && outerDeadline.Before(deadline) {
		deadline = outerDeadline
	}
	return context.WithDeadline(context.WithoutCancel(ctx), deadline)
}
