package finalityanchorwitnessintentpgv2

import (
	"bytes"
	"context"
	"math"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const (
	loadAuthoritySQLV2 = "select principal_id, authorized_effect_id, state_namespace, " +
		"principal_binding_sha256, allowed_operation, authorized_idempotency_key, " +
		"authorized_mutation_request_sha256, current_policy_revision, current_witness_policy_sha256, " +
		"https_authority, server_name, alpn, server_spki_sha256, server_ca_bundle_sha256, " +
		"server_ca_generation, client_principal_id, client_certificate_spki_sha256, " +
		"client_spki_mapping_generation, witness_namespace, witness_policy_sha256, " +
		"prepare_path, finalize_path, resolve_path, manifest_raw, manifest_sha256 " +
		"from " + CandidateSchemaV2 + ".load_current_authority_v2($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
	insertOrLoadSQLV2 = "select disposition, canonical_intent_raw from " + CandidateSchemaV2 +
		".insert_or_load_resolve_only_v2($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"
)

type transactionV2 struct {
	db          databaseTransactionV2
	principalID string
	mode        ModeV2
	spec        finalityanchorwitnessintentv2.IntentSpecViewV2
	closed      bool

	authorityLoaded  bool
	insertedOrLoaded bool
	manifestSHA256   string
	policyRevision   uint64
}

func (tx *transactionV2) usableV2() bool {
	return tx != nil && tx.db != nil && !tx.closed && tx.mode == ModeCreatorV2 &&
		tx.principalID != "" && tx.spec.PrincipalID == tx.principalID
}

func (tx *transactionV2) LoadCurrentIntentAuthorityForUpdate(
	ctx context.Context,
	spec finalityanchorwitnessintentv2.IntentSpecV2,
) (finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2, error) {
	if !tx.usableV2() || ctx == nil || tx.authorityLoaded || tx.insertedOrLoaded {
		return finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2{}, ErrModeViolationV2
	}
	view, err := spec.FieldsV2()
	if err != nil || !sameSpecViewV2(tx.spec, view) {
		return finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}

	var (
		principalID, authorizedEffectID, stateNamespace, principalBindingSHA256 string
		allowedOperation, authorizedIdempotencyKey, authorizedRequestSHA256     string
		currentPolicyRevision                                                   int64
		currentWitnessPolicySHA256                                              string
		httpsAuthority, serverName, alpn, serverSPKISHA256                      string
		serverCABundleSHA256                                                    string
		serverCAGeneration                                                      int64
		clientPrincipalID, clientCertificateSPKISHA256                          string
		clientSPKIMappingGeneration                                             int64
		witnessNamespace, witnessPolicySHA256                                   string
		preparePath, finalizePath, resolvePath                                  string
		manifestRaw                                                             []byte
		manifestSHA256                                                          string
	)
	err = tx.db.QueryRow(
		ctx, loadAuthoritySQLV2,
		tx.principalID, string(tx.mode), view.IntentID, view.EffectID,
		view.StateNamespace, view.Operation, view.IdempotencyKey,
		view.PrincipalBindingSHA256, view.MutationRequestSHA256, view.CanonicalRequestRaw,
	).Scan(
		&principalID, &authorizedEffectID, &stateNamespace, &principalBindingSHA256,
		&allowedOperation, &authorizedIdempotencyKey, &authorizedRequestSHA256,
		&currentPolicyRevision, &currentWitnessPolicySHA256,
		&httpsAuthority, &serverName, &alpn, &serverSPKISHA256, &serverCABundleSHA256,
		&serverCAGeneration, &clientPrincipalID, &clientCertificateSPKISHA256,
		&clientSPKIMappingGeneration, &witnessNamespace, &witnessPolicySHA256,
		&preparePath, &finalizePath, &resolvePath, &manifestRaw, &manifestSHA256,
	)
	if err != nil {
		return finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2{}, classifyPreCommitErrorV2(err)
	}
	if currentPolicyRevision <= 0 || serverCAGeneration <= 0 || clientSPKIMappingGeneration <= 0 {
		return finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(
		finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
			HTTPSAuthority: httpsAuthority, ServerName: serverName, ALPN: alpn,
			ServerSPKISHA256: serverSPKISHA256, ServerCABundleSHA256: serverCABundleSHA256,
			ServerCAGeneration: uint64(serverCAGeneration), ClientPrincipalID: clientPrincipalID,
			ClientCertificateSPKISHA256: clientCertificateSPKISHA256,
			ClientSPKIMappingGeneration: uint64(clientSPKIMappingGeneration),
			WitnessNamespace:            witnessNamespace, WitnessPolicySHA256: witnessPolicySHA256,
			PreparePath: preparePath, FinalizePath: finalizePath, ResolvePath: resolvePath,
		},
	)
	if err != nil {
		return finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	canonicalManifest, canonicalErr := manifest.CanonicalCopyV2()
	canonicalManifestSHA, digestErr := manifest.SHA256V2()
	if canonicalErr != nil || digestErr != nil || !bytes.Equal(canonicalManifest, manifestRaw) ||
		canonicalManifestSHA != manifestSHA256 || principalID != view.PrincipalID ||
		authorizedEffectID != view.EffectID || stateNamespace != view.StateNamespace ||
		principalBindingSHA256 != view.PrincipalBindingSHA256 || allowedOperation != view.Operation ||
		authorizedIdempotencyKey != view.IdempotencyKey ||
		authorizedRequestSHA256 != view.MutationRequestSHA256 {
		return finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	protected, err := finalityanchorwitnessintentv2.NewProtectedIntentAuthorityV2(
		finalityanchorwitnessintentv2.ProtectedIntentAuthorityFieldsV2{
			PrincipalID: principalID, AuthorizedEffectID: authorizedEffectID,
			AuthorizedStateNamespace:         stateNamespace,
			AuthorizedPrincipalBindingSHA256: principalBindingSHA256,
			AllowedOperation:                 allowedOperation, AuthorizedIdempotencyKey: authorizedIdempotencyKey,
			AuthorizedMutationRequestSHA256: authorizedRequestSHA256,
			CurrentPolicyRevision:           uint64(currentPolicyRevision),
			CurrentWitnessPolicySHA256:      currentWitnessPolicySHA256,
			EndpointManifest:                manifest,
		},
	)
	if err != nil {
		return finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	tx.authorityLoaded = true
	tx.manifestSHA256 = manifestSHA256
	tx.policyRevision = uint64(currentPolicyRevision)
	return protected, nil
}

func (tx *transactionV2) InsertOrLoadResolveOnlyIntent(
	ctx context.Context,
	intent finalityanchorwitnessintentv2.DurableIntentV2,
) (finalityanchorwitnessintentv2.IntentSlotV2, error) {
	if !tx.usableV2() || ctx == nil || !tx.authorityLoaded || tx.insertedOrLoaded {
		return finalityanchorwitnessintentv2.IntentSlotV2{}, ErrModeViolationV2
	}
	fields, err := intent.FieldsV2()
	if err != nil || fields.WitnessPolicyRevision > math.MaxInt64 ||
		fields.IntentID != tx.spec.IntentID || fields.EffectID != tx.spec.EffectID ||
		fields.PrincipalID != tx.spec.PrincipalID || fields.StateNamespace != tx.spec.StateNamespace ||
		fields.Operation != tx.spec.Operation || fields.IdempotencyKey != tx.spec.IdempotencyKey ||
		fields.MutationRequestSHA256 != tx.spec.MutationRequestSHA256 ||
		!bytes.Equal(fields.CanonicalRequestRaw, tx.spec.CanonicalRequestRaw) ||
		fields.WitnessEndpointManifestSHA256 != tx.manifestSHA256 ||
		fields.WitnessPolicyRevision != tx.policyRevision ||
		fields.Phase != finalityanchorwitnessintentv2.IntentPhaseResolveOnlyV2 {
		return finalityanchorwitnessintentv2.IntentSlotV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	intentRaw, rawErr := intent.CanonicalCopyV2()
	intentSHA256, digestErr := intent.SHA256V2()
	if rawErr != nil || digestErr != nil || len(intentRaw) == 0 ||
		len(intentRaw) > finalityanchorwitnessintentv2.MaximumDurableIntentDocumentV2 {
		return finalityanchorwitnessintentv2.IntentSlotV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	var disposition string
	var storedRaw []byte
	err = tx.db.QueryRow(
		ctx, insertOrLoadSQLV2,
		tx.principalID, string(tx.mode), fields.IntentID, fields.EffectID,
		fields.StateNamespace, fields.Operation, fields.IdempotencyKey,
		tx.spec.PrincipalBindingSHA256, fields.MutationRequestSHA256, fields.CanonicalRequestRaw,
		fields.WitnessEndpointManifestSHA256, int64(fields.WitnessPolicyRevision),
		fields.Phase, intentSHA256, intentRaw,
	).Scan(&disposition, &storedRaw)
	if err != nil {
		return finalityanchorwitnessintentv2.IntentSlotV2{}, classifyPreCommitErrorV2(err)
	}
	if len(storedRaw) == 0 || len(storedRaw) > finalityanchorwitnessintentv2.MaximumDurableIntentDocumentV2 ||
		!bytes.Equal(storedRaw, intentRaw) {
		return finalityanchorwitnessintentv2.IntentSlotV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	stored, err := finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(storedRaw)
	if err != nil {
		return finalityanchorwitnessintentv2.IntentSlotV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	var slot finalityanchorwitnessintentv2.IntentSlotV2
	switch finalityanchorwitnessintentv2.InsertDispositionV2(disposition) {
	case finalityanchorwitnessintentv2.InsertKnownNewV2:
		slot, err = finalityanchorwitnessintentv2.NewKnownNewIntentSlotV2(stored)
	case finalityanchorwitnessintentv2.InsertExistingExactV2:
		slot, err = finalityanchorwitnessintentv2.NewExistingExactIntentSlotV2(stored)
	default:
		return finalityanchorwitnessintentv2.IntentSlotV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	if err != nil {
		return finalityanchorwitnessintentv2.IntentSlotV2{},
			finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	tx.insertedOrLoaded = true
	return slot, nil
}

func sameSpecViewV2(
	left finalityanchorwitnessintentv2.IntentSpecViewV2,
	right finalityanchorwitnessintentv2.IntentSpecViewV2,
) bool {
	return left.IntentID == right.IntentID && left.EffectID == right.EffectID &&
		left.PrincipalID == right.PrincipalID && left.StateNamespace == right.StateNamespace &&
		left.Operation == right.Operation && left.IdempotencyKey == right.IdempotencyKey &&
		left.PrincipalBindingSHA256 == right.PrincipalBindingSHA256 &&
		left.MutationRequestSHA256 == right.MutationRequestSHA256 &&
		bytes.Equal(left.CanonicalRequestRaw, right.CanonicalRequestRaw)
}

var _ finalityanchorwitnessintentv2.TransactionV2 = (*transactionV2)(nil)
