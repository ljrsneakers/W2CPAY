package finalityanchorwitnessdispatchpgv2

import (
	"context"
	"crypto"
	"crypto/tls"
	"math"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

const loadCurrentEndpointSQLV2 = "select " +
	"durable_intent_sha256, intent_id, effect_id, principal_id, witness_namespace, operation, " +
	"idempotency_key, mutation_request_sha256, endpoint_manifest_sha256, policy_revision, " +
	"canonical_intent_raw, canonical_request_raw, " +
	"current_witness_policy_sha256, current_principal_binding_sha256, " +
	"https_authority, server_name, alpn, server_spki_sha256, " +
	"server_ca_bundle_sha256, server_ca_generation, client_principal_id, " +
	"client_certificate_spki_sha256, client_spki_mapping_generation, manifest_witness_namespace, " +
	"manifest_witness_policy_sha256, prepare_path, finalize_path, resolve_path, manifest_raw, " +
	"manifest_sha256, canonical_server_ca_bundle_raw, credential_locator, mapping_principal_id, " +
	"mapping_generation, mapping_client_spki_sha256, client_certificate_chain_der " +
	"from " + CandidateSchemaV2 +
	".begin_current_endpoint_dispatch_v2($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"

const configureDispatchTransactionSQLV2 = "select " +
	"set_config('lock_timeout', '3s', true), " +
	"set_config('statement_timeout', '4s', true), " +
	"set_config('idle_in_transaction_session_timeout', '70s', true), " +
	"set_config('synchronous_commit', 'on', true)"

func New(
	pool *pgxpool.Pool,
	credentials CredentialProviderV2,
	config ConfigV2,
) (*StoreV2, error) {
	if pool == nil {
		return nil, ErrInvalidConfigurationV2
	}
	return newStoreV2(poolStarterV2{pool: pool}, credentials, config)
}

func newStoreV2(
	starter transactionStarterV2,
	credentials CredentialProviderV2,
	config ConfigV2,
) (*StoreV2, error) {
	if starter == nil || credentials == nil || config.Mode != ModeDispatcherV2 ||
		!principalIdentifierV2.MatchString(config.PrincipalID) {
		return nil, ErrInvalidConfigurationV2
	}
	return &StoreV2{
		starter: starter, credentials: credentials,
		principalID: config.PrincipalID, mode: config.Mode,
	}, nil
}

// WithCurrentEndpointForDispatch holds one explicit transaction across fn.
// It never retries fn. A protected load/provider failure invokes fn zero times.
// A callback error is returned by exact identity only after a known-successful
// signer release and transaction rollback. Callback success also returns nil
// only after both cleanup acknowledgements. This read/lock transaction never
// COMMITs, so an accidental SECURITY DEFINER write cannot become durable.
func (store *StoreV2) WithCurrentEndpointForDispatch(
	ctx context.Context,
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	fn func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error,
) error {
	if store == nil || store.starter == nil || store.credentials == nil || ctx == nil || fn == nil ||
		!validSelectorV2(selector) || selector.PrincipalID != store.principalID {
		return ErrStoreInvariantV2
	}
	acquisitionCtx, cancelAcquisition := context.WithTimeout(ctx, AcquisitionBudgetV2)
	defer cancelAcquisition()
	dbtx, err := store.starter.BeginTx(acquisitionCtx, pgx.TxOptions{
		IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		return ErrCurrentEndpointUnavailableV2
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

	if _, err = dbtx.Exec(acquisitionCtx, configureDispatchTransactionSQLV2); err != nil {
		return ErrCurrentEndpointUnavailableV2
	}
	rows, err := dbtx.Query(
		acquisitionCtx,
		loadCurrentEndpointSQLV2,
		store.principalID,
		string(store.mode),
		selector.DurableIntentSHA256,
		selector.IntentID,
		selector.EffectID,
		selector.PrincipalID,
		selector.WitnessNamespace,
		selector.Operation,
		selector.IdempotencyKey,
		selector.MutationRequestSHA256,
		selector.WitnessEndpointManifestSHA256,
		int64(selector.WitnessPolicyRevision),
	)
	if err != nil {
		return ErrCurrentEndpointUnavailableV2
	}
	defer rows.Close()
	if !rows.Next() {
		return ErrCurrentEndpointUnavailableV2
	}
	row, err := scanLockedEndpointV2(rows)
	if err != nil || rows.Next() || rows.Err() != nil || !row.matchesSelectorV2(selector) {
		return ErrCurrentEndpointUnavailableV2
	}
	rows.Close()

	credentialSelector, err := row.credentialSelectorV2()
	if err != nil {
		return ErrCurrentEndpointUnavailableV2
	}
	manifest, err := row.prevalidatePublicMaterialV2()
	if err != nil {
		return ErrCurrentEndpointUnavailableV2
	}
	credentialCtx, cancelCredential := context.WithTimeout(acquisitionCtx, CredentialLoadBudgetV2)
	lease, err = acquireCredentialLeaseV2(store.credentials, credentialCtx, credentialSelector)
	cancelCredential()
	if err != nil || lease == nil {
		return ErrCurrentEndpointUnavailableV2
	}
	signer, err := signerFromLeaseV2(lease)
	if err != nil {
		return ErrCurrentEndpointUnavailableV2
	}
	endpoint, err := row.protectedEndpointV2(manifest, tls.Certificate{
		Certificate: cloneDERChainV2(row.clientCertificateChainDER),
		PrivateKey:  signer,
	})
	if err != nil {
		return ErrCurrentEndpointUnavailableV2
	}
	if acquisitionCtx.Err() != nil {
		return ErrCurrentEndpointUnavailableV2
	}
	cancelAcquisition()

	callbackErr := fn(endpoint)
	// Release plus the transaction completion command share one bounded slice
	// of the caller's outer dispatch lease. Only the deferred best-effort cleanup
	// below may extend beyond that lease, and its result never authorizes output.
	completionCtx, cancelCompletion := completionContextV2(ctx)
	defer cancelCompletion()
	releaseErr := releaseCredentialLeaseV2(lease, completionCtx)
	released = releaseErr == nil
	rollbackErr := rollbackTransactionV2(completionCtx, dbtx)
	closed = rollbackErr == nil
	if releaseErr != nil || rollbackErr != nil {
		return ErrCompletionUnknownV2
	}
	if callbackErr != nil {
		return callbackErr
	}
	return nil
}

// Keep exactly one PostgreSQL Rollback call site. Both the normal completion
// path and best-effort fallback use this function; neither can authorize retry.
func rollbackTransactionV2(ctx context.Context, transaction databaseTransactionV2) error {
	return transaction.Rollback(ctx)
}

func acquireCredentialLeaseV2(
	provider CredentialProviderV2,
	ctx context.Context,
	locator LockedCredentialLocatorV2,
) (lease CredentialLeaseV2, err error) {
	defer func() {
		if recover() != nil {
			lease = nil
			err = ErrStoreInvariantV2
		}
	}()
	return provider.AcquireSignerForLockedCredentialV2(ctx, locator)
}

func signerFromLeaseV2(lease CredentialLeaseV2) (signer crypto.Signer, err error) {
	defer func() {
		if recover() != nil {
			signer = nil
			err = ErrStoreInvariantV2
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

func validSelectorV2(value finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2) bool {
	return nonzeroDigestV2(value.DurableIntentSHA256) && principalIdentifierV2.MatchString(value.IntentID) &&
		nonzeroDigestV2(value.EffectID) && principalIdentifierV2.MatchString(value.PrincipalID) &&
		principalIdentifierV2.MatchString(value.WitnessNamespace) &&
		(value.Operation == "prepare" || value.Operation == "finalize") &&
		principalIdentifierV2.MatchString(value.IdempotencyKey) &&
		nonzeroDigestV2(value.MutationRequestSHA256) &&
		nonzeroDigestV2(value.WitnessEndpointManifestSHA256) &&
		value.WitnessPolicyRevision > 0 && value.WitnessPolicyRevision <= math.MaxInt64
}

func nonzeroDigestV2(value string) bool {
	return digestV2.MatchString(value) && value != "0000000000000000000000000000000000000000000000000000000000000000"
}

func cloneDERChainV2(value [][]byte) [][]byte {
	cloned := make([][]byte, len(value))
	for index := range value {
		cloned[index] = append([]byte(nil), value[index]...)
	}
	return cloned
}

var _ finalityanchorwitnessdispatchv2.CurrentEndpointStoreV2 = (*StoreV2)(nil)
