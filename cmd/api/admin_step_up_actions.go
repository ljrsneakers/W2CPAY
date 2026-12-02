package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	adminInvoiceResolveNoValidPaymentAction = "invoice.resolve_no_valid_payment"
	adminInvoiceStepUpResourceType          = "INVOICE"
	adminInvoiceManualPermission            = "invoice.manual_confirm"
	adminInvoiceResolveNoValidPaymentMethod = "POST"
	adminInvoiceResolveNoValidPaymentRoute  = "/api/admin/v1/invoices/{invoice_no}/actions/resolve-no-valid-payment"

	adminMerchantCreateAction           = "merchant.create"
	adminMerchantCollectionResourceType = "MERCHANT_COLLECTION"
	adminMerchantWritePermission        = "merchant.write"
	adminMerchantCreateMethod           = "POST"
	adminMerchantCreateRoute            = "/api/admin/v1/merchants"
	adminMerchantCollectionReference    = "merchant_collection"
	adminMerchantCollectionResourceID   = "bb05e80a-6b7e-4bda-967e-176c350c3046"

	adminStoreCreateAction          = "store.create"
	adminMerchantStepUpResourceType = "MERCHANT"
	adminStoreWritePermission       = "store.write"
	adminStoreCreateMethod          = "POST"
	adminStoreCreateRoute           = "/api/admin/v1/merchants/{merchant_no}/stores"

	adminMerchantUpdateAction   = "merchant.update_configuration"
	adminMerchantActivateAction = "merchant.activate"
	adminMerchantUpdateMethod   = "PUT"
	adminMerchantActivateMethod = "POST"
	adminMerchantUpdateRoute    = "/api/admin/v1/merchants/{merchant_no}"
	adminMerchantActivateRoute  = "/api/admin/v1/merchants/{merchant_no}/actions/activate"

	adminStoreUpdateAction       = "store.update_configuration"
	adminStoreActivateAction     = "store.activate"
	adminStoreStepUpResourceType = "STORE"
	adminStoreUpdateMethod       = "PUT"
	adminStoreActivateMethod     = "POST"
	adminStoreUpdateRoute        = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}"
	adminStoreActivateRoute      = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate"

	adminAPIKeyCreateAction     = "api_key.create"
	adminAPIKeyCreatePermission = "api_key.create"
	adminAPIKeyCreateMethod     = "POST"
	adminAPIKeyCreateRoute      = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys"

	adminAPIKeyRevokeAction       = "api_key.revoke"
	adminAPIKeyRevokePermission   = "api_key.revoke"
	adminAPIKeyStepUpResourceType = "API_KEY"
	adminAPIKeyRevokeMethod       = "POST"
	adminAPIKeyRevokeRoute        = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke"

	adminWebhookCreateAction   = "webhook.endpoint.create"
	adminWebhookVerifyAction   = "webhook.endpoint.verify"
	adminWebhookActivateAction = "webhook.endpoint.activate"
	adminWebhookRotateAction   = "webhook.endpoint.rotate_secret"
	adminWebhookDisableAction  = "webhook.endpoint.disable"
	adminWebhookResourceType   = "WEBHOOK_ENDPOINT"
	adminWebhookCreateRoute    = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints"
	adminWebhookVerifyRoute    = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}/actions/request-verification"
	adminWebhookActivateRoute  = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}/actions/activate"
	adminWebhookRotateRoute    = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}/actions/rotate-secret"
	adminWebhookDisableRoute   = "/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}/actions/disable"

	adminWitnessCredentialRotateAction    = "witness.credential.rotate"
	adminWitnessCredentialResourceType    = "WITNESS_CREDENTIAL"
	adminWitnessCredentialResourceRef     = "platform-witness-credential"
	adminWitnessCredentialResourceID      = "b938dc88-7f4c-4b6f-a9cc-04eb1ae631ef"
	adminWitnessCredentialWritePermission = "setting.write"
	adminWitnessCredentialRotateMethod    = "POST"
	adminWitnessCredentialRotateRoute     = "/api/admin/v1/platform/witness-credentials/actions/rotate"
)

type adminStepUpActionRowQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// postgresAdminStepUpActionResolver is deliberately a static registry. Each
// future high-risk action must add an explicit policy, public-reference
// resolver, merchant-scope check, HTTP method, and canonical route template.
type postgresAdminStepUpActionResolver struct {
	queryer adminStepUpActionRowQuerier
	// invoiceQueryer runs ONLY the invoice-resolution read (resolveInvoiceAction).
	// It defaults to queryer, but production routes it to the read-only pool so
	// the payments.invoices SELECT lands on w2cpay_readonly (which retains that
	// grant) rather than w2cpay_api (whose SELECT 000022 revoked -> 42501). All
	// other reads on this resolver stay on queryer (merchant.merchants / webhook
	// function), which the api login is still granted.
	invoiceQueryer adminStepUpActionRowQuerier
}

func newPostgresAdminStepUpActionResolver(
	queryer adminStepUpActionRowQuerier,
	invoiceQueryer ...adminStepUpActionRowQuerier,
) (*postgresAdminStepUpActionResolver, error) {
	if isNilAdminStepUpActionDependency(queryer) {
		return nil, auth.ErrAdminStepUpActionUnavailable
	}
	// Default the invoice read to the primary queryer; production supplies a
	// read-only pool as the optional override. A typed-nil override is ignored
	// so it can never null out the invoice read (fail-safe to current behavior).
	invoice := queryer
	if len(invoiceQueryer) > 0 && !isNilAdminStepUpActionDependency(invoiceQueryer[0]) {
		invoice = invoiceQueryer[0]
	}
	return &postgresAdminStepUpActionResolver{
		queryer:        queryer,
		invoiceQueryer: invoice,
	}, nil
}

func (resolver *postgresAdminStepUpActionResolver) ResolveAdminStepUpAction(
	ctx context.Context,
	principal auth.AdminRequestPrincipal,
	actionCode string,
	resourceType string,
	resourceRef string,
	rawBodyHash [sha256.Size]byte,
) (auth.AdminStepUpBinding, error) {
	if resolver == nil ||
		isNilAdminStepUpActionDependency(resolver.queryer) ||
		isNilAdminStepUpActionDependency(resolver.invoiceQueryer) ||
		ctx == nil ||
		ctx.Err() != nil ||
		principal.Authorization == nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}

	switch actionCode {
	case adminInvoiceResolveNoValidPaymentAction:
		return resolver.resolveInvoiceAction(
			ctx,
			principal.Authorization,
			resourceType,
			resourceRef,
			rawBodyHash,
		)
	case adminMerchantCreateAction:
		return resolveMerchantCollectionAction(
			principal.Authorization,
			resourceType,
			resourceRef,
			rawBodyHash,
		)
	case adminStoreCreateAction:
		return resolver.resolveStoreCreateAction(
			ctx,
			principal.Authorization,
			resourceType,
			resourceRef,
			rawBodyHash,
		)
	case adminMerchantUpdateAction:
		return resolver.resolveMerchantExactAction(
			ctx,
			principal.Authorization,
			actionCode,
			resourceType,
			resourceRef,
			rawBodyHash,
			false,
		)
	case adminMerchantActivateAction:
		return resolver.resolveMerchantExactAction(
			ctx,
			principal.Authorization,
			actionCode,
			resourceType,
			resourceRef,
			rawBodyHash,
			true,
		)
	case adminStoreUpdateAction,
		adminStoreActivateAction,
		adminAPIKeyCreateAction, adminWebhookCreateAction:
		return resolver.resolveStoreExactAction(
			ctx,
			principal.Authorization,
			actionCode,
			resourceType,
			resourceRef,
			rawBodyHash,
		)
	case adminAPIKeyRevokeAction:
		return resolver.resolveAPIKeyExactAction(
			ctx,
			principal.Authorization,
			resourceType,
			resourceRef,
			rawBodyHash,
		)
	case adminWebhookVerifyAction, adminWebhookActivateAction, adminWebhookRotateAction, adminWebhookDisableAction:
		return resolver.resolveWebhookEndpointAction(ctx, principal.Authorization, actionCode, resourceType, resourceRef, rawBodyHash)
	case adminWitnessCredentialRotateAction:
		return resolveWitnessCredentialRotationAction(
			principal.Authorization,
			resourceType,
			resourceRef,
			rawBodyHash,
		)
	default:
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
}

func resolveWitnessCredentialRotationAction(
	authorization *auth.Authorization,
	resourceType string,
	resourceRef string,
	rawBodyHash [sha256.Size]byte,
) (auth.AdminStepUpBinding, error) {
	if authorization == nil ||
		resourceType != adminWitnessCredentialResourceType ||
		resourceRef != adminWitnessCredentialResourceRef {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	if !authorization.Allows(adminWitnessCredentialWritePermission, nil) {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionForbidden
	}
	requestHash, err := auth.BuildAdminStepUpRequestHash(
		adminWitnessCredentialRotateAction,
		adminWitnessCredentialResourceType,
		adminWitnessCredentialResourceID,
		adminWitnessCredentialRotateMethod,
		adminWitnessCredentialRotateRoute,
		rawBodyHash,
	)
	if err != nil {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionUnavailable
	}
	return auth.AdminStepUpBinding{
		ActionCode:   adminWitnessCredentialRotateAction,
		ResourceType: adminWitnessCredentialResourceType,
		ResourceID:   adminWitnessCredentialResourceID,
		RequestHash:  requestHash,
	}, nil
}

func (resolver *postgresAdminStepUpActionResolver) resolveMerchantExactAction(
	ctx context.Context,
	authorization *auth.Authorization,
	actionCode string,
	resourceType string,
	resourceRef string,
	rawBodyHash [sha256.Size]byte,
	platformOnly bool,
) (auth.AdminStepUpBinding, error) {
	if resourceType != adminMerchantStepUpResourceType ||
		!validAdminStepUpMerchantReference(resourceRef) {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	platformAllowed, merchantIDs, scopeErr :=
		adminStepUpUUIDPermissionScopes(
			authorization,
			adminMerchantWritePermission,
		)
	if scopeErr != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	if platformOnly && !platformAllowed {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionForbidden
	}
	var resourceID, merchantID string
	err := resolver.queryer.QueryRow(ctx, `
		SELECT merchant.id::text, merchant.id::text
		FROM merchant.merchants AS merchant
		WHERE merchant.merchant_no = $1
		  AND (
		    $2::boolean
		    OR merchant.id = ANY($3::uuid[])
		  )
	`, resourceRef, platformAllowed, merchantIDs).Scan(
		&resourceID,
		&merchantID,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.AdminStepUpBinding{},
				auth.ErrAdminStepUpActionForbidden
		}
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	if platformOnly {
		if !authorization.Allows(adminMerchantWritePermission, nil) {
			return auth.AdminStepUpBinding{},
				auth.ErrAdminStepUpActionForbidden
		}
	} else if !authorization.Allows(
		adminMerchantWritePermission,
		&merchantID,
	) {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionForbidden
	}
	method, route, ok := adminMerchantExactActionHTTP(actionCode)
	if !ok {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionInvalid
	}
	requestHash, err := auth.BuildAdminStepUpRequestHash(
		actionCode,
		adminMerchantStepUpResourceType,
		resourceID,
		method,
		route,
		rawBodyHash,
	)
	if err != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	return auth.AdminStepUpBinding{
		ActionCode:   actionCode,
		ResourceType: adminMerchantStepUpResourceType,
		ResourceID:   resourceID,
		RequestHash:  requestHash,
	}, nil
}

func (resolver *postgresAdminStepUpActionResolver) resolveStoreExactAction(
	ctx context.Context,
	authorization *auth.Authorization,
	actionCode string,
	resourceType string,
	resourceRef string,
	rawBodyHash [sha256.Size]byte,
) (auth.AdminStepUpBinding, error) {
	merchantNo, storeNo, valid := parseAdminStepUpStoreReference(resourceRef)
	if resourceType != adminStoreStepUpResourceType || !valid {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	permission, ok := adminStoreResourceActionPermission(actionCode)
	if !ok {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	platformAllowed, merchantIDs, scopeErr :=
		adminStepUpUUIDPermissionScopes(
			authorization,
			permission,
		)
	if scopeErr != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	var resourceID, merchantID string
	statement := `
		SELECT store.id::text, merchant.id::text
		FROM merchant.merchants AS merchant
		JOIN merchant.stores AS store
		  ON store.merchant_id = merchant.id
		WHERE merchant.merchant_no = $1
		  AND store.store_no = $2
		  AND (
		    $3::boolean
		    OR merchant.id = ANY($4::uuid[])
		  )
	`
	if actionCode == adminAPIKeyCreateAction {
		statement += `
		  AND merchant.status = 'ACTIVE'
		  AND store.status = 'ACTIVE'
		`
	}
	err := resolver.queryer.QueryRow(
		ctx,
		statement,
		merchantNo,
		storeNo,
		platformAllowed,
		merchantIDs,
	).Scan(
		&resourceID,
		&merchantID,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.AdminStepUpBinding{},
				auth.ErrAdminStepUpActionForbidden
		}
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	if !authorization.Allows(permission, &merchantID) {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionForbidden
	}
	method, route, ok := adminStoreExactActionHTTP(actionCode)
	if !ok {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionInvalid
	}
	requestHash, err := auth.BuildAdminStepUpRequestHash(
		actionCode,
		adminStoreStepUpResourceType,
		resourceID,
		method,
		route,
		rawBodyHash,
	)
	if err != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	return auth.AdminStepUpBinding{
		ActionCode:   actionCode,
		ResourceType: adminStoreStepUpResourceType,
		ResourceID:   resourceID,
		RequestHash:  requestHash,
	}, nil
}

func adminMerchantExactActionHTTP(actionCode string) (string, string, bool) {
	switch actionCode {
	case adminMerchantUpdateAction:
		return adminMerchantUpdateMethod, adminMerchantUpdateRoute, true
	case adminMerchantActivateAction:
		return adminMerchantActivateMethod, adminMerchantActivateRoute, true
	default:
		return "", "", false
	}
}

func adminStoreExactActionHTTP(actionCode string) (string, string, bool) {
	switch actionCode {
	case adminStoreUpdateAction:
		return adminStoreUpdateMethod, adminStoreUpdateRoute, true
	case adminStoreActivateAction:
		return adminStoreActivateMethod, adminStoreActivateRoute, true
	case adminAPIKeyCreateAction:
		return adminAPIKeyCreateMethod, adminAPIKeyCreateRoute, true
	case adminWebhookCreateAction:
		return http.MethodPost, adminWebhookCreateRoute, true
	default:
		return "", "", false
	}
}

func adminStoreResourceActionPermission(actionCode string) (string, bool) {
	switch actionCode {
	case adminStoreUpdateAction, adminStoreActivateAction, adminWebhookCreateAction:
		return adminStoreWritePermission, true
	case adminAPIKeyCreateAction:
		return adminAPIKeyCreatePermission, true
	default:
		return "", false
	}
}

func parseAdminStepUpStoreReference(value string) (string, string, bool) {
	if strings.Count(value, "/") != 1 {
		return "", "", false
	}
	merchantNo, storeNo, _ := strings.Cut(value, "/")
	if !validAdminStepUpMerchantReference(merchantNo) ||
		!validAdminStepUpPublicReference(storeNo, "s_", 3, 32) {
		return "", "", false
	}
	return merchantNo, storeNo, true
}

func (resolver *postgresAdminStepUpActionResolver) resolveAPIKeyExactAction(
	ctx context.Context,
	authorization *auth.Authorization,
	resourceType string,
	resourceRef string,
	rawBodyHash [sha256.Size]byte,
) (auth.AdminStepUpBinding, error) {
	merchantNo, storeNo, keyID, valid :=
		parseAdminStepUpAPIKeyReference(resourceRef)
	if resourceType != adminAPIKeyStepUpResourceType || !valid {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	platformAllowed, merchantIDs, scopeErr :=
		adminStepUpUUIDPermissionScopes(
			authorization,
			adminAPIKeyRevokePermission,
		)
	if scopeErr != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	var resourceID, merchantID string
	err := resolver.queryer.QueryRow(ctx, `
		SELECT api_key.id::text, merchant.id::text
		FROM merchant.merchants AS merchant
		JOIN merchant.stores AS store
		  ON store.merchant_id = merchant.id
		JOIN merchant.api_keys AS api_key
		  ON api_key.merchant_id = merchant.id
		 AND api_key.store_id = store.id
		WHERE merchant.merchant_no = $1
		  AND store.store_no = $2
		  AND api_key.key_id = $3
		  AND (
		    $4::boolean
		    OR merchant.id = ANY($5::uuid[])
		  )
	`,
		merchantNo,
		storeNo,
		keyID,
		platformAllowed,
		merchantIDs,
	).Scan(&resourceID, &merchantID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.AdminStepUpBinding{},
				auth.ErrAdminStepUpActionForbidden
		}
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	if !authorization.Allows(
		adminAPIKeyRevokePermission,
		&merchantID,
	) {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionForbidden
	}
	requestHash, err := auth.BuildAdminStepUpRequestHash(
		adminAPIKeyRevokeAction,
		adminAPIKeyStepUpResourceType,
		resourceID,
		adminAPIKeyRevokeMethod,
		adminAPIKeyRevokeRoute,
		rawBodyHash,
	)
	if err != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	return auth.AdminStepUpBinding{
		ActionCode:   adminAPIKeyRevokeAction,
		ResourceType: adminAPIKeyStepUpResourceType,
		ResourceID:   resourceID,
		RequestHash:  requestHash,
	}, nil
}

func parseAdminStepUpAPIKeyReference(
	value string,
) (string, string, string, bool) {
	if strings.Count(value, "/") != 2 {
		return "", "", "", false
	}
	merchantNo, remainder, _ := strings.Cut(value, "/")
	storeNo, keyID, _ := strings.Cut(remainder, "/")
	if !validAdminStepUpMerchantReference(merchantNo) ||
		!validAdminStepUpPublicReference(storeNo, "s_", 3, 32) ||
		!validAdminStepUpAPIKeyReference(keyID) {
		return "", "", "", false
	}
	return merchantNo, storeNo, keyID, true
}

func validAdminStepUpAPIKeyReference(value string) bool {
	const prefix = "w2c_pk_live_"
	if len(value) != len(prefix)+32 ||
		!strings.HasPrefix(value, prefix) {
		return false
	}
	for _, character := range []byte(value[len(prefix):]) {
		if !((character >= 'a' && character <= 'z') ||
			(character >= '2' && character <= '7')) {
			return false
		}
	}
	return true
}

func (resolver *postgresAdminStepUpActionResolver) resolveWebhookEndpointAction(ctx context.Context, authorization *auth.Authorization, actionCode, resourceType, resourceRef string, rawBodyHash [sha256.Size]byte) (auth.AdminStepUpBinding, error) {
	if resourceType != adminWebhookResourceType || strings.Count(resourceRef, "/") != 2 {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	merchantNo, rest, _ := strings.Cut(resourceRef, "/")
	storeNo, endpointNo, _ := strings.Cut(rest, "/")
	if !validAdminStepUpMerchantReference(merchantNo) || !validAdminStepUpPublicReference(storeNo, "s_", 3, 32) || !validAdminWebhookEndpointReference(endpointNo) {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	platform, ids, e := adminStepUpUUIDPermissionScopes(authorization, adminStoreWritePermission)
	if e != nil {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionUnavailable
	}
	var resourceID, merchantID string
	e = resolver.queryer.QueryRow(ctx, `SELECT resource_id::text,merchant_id::text FROM webhook.resolve_endpoint_step_up_v1($1::varchar,$2::varchar,$3::varchar,$4::boolean,$5::uuid[])`, merchantNo, storeNo, endpointNo, platform, ids).Scan(&resourceID, &merchantID)
	if e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionForbidden
		}
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionUnavailable
	}
	if !authorization.Allows(adminStoreWritePermission, &merchantID) {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionForbidden
	}
	route, ok := adminWebhookActionRoute(actionCode)
	if !ok {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	h, e := auth.BuildAdminStepUpRequestHash(actionCode, adminWebhookResourceType, resourceID, http.MethodPost, route, rawBodyHash)
	if e != nil {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionUnavailable
	}
	return auth.AdminStepUpBinding{ActionCode: actionCode, ResourceType: adminWebhookResourceType, ResourceID: resourceID, RequestHash: h}, nil
}
func adminWebhookActionRoute(action string) (string, bool) {
	switch action {
	case adminWebhookVerifyAction:
		return adminWebhookVerifyRoute, true
	case adminWebhookActivateAction:
		return adminWebhookActivateRoute, true
	case adminWebhookRotateAction:
		return adminWebhookRotateRoute, true
	case adminWebhookDisableAction:
		return adminWebhookDisableRoute, true
	}
	return "", false
}
func validAdminWebhookEndpointReference(v string) bool {
	if len(v) < 21 || len(v) > 69 || !strings.HasPrefix(v, "whep_") {
		return false
	}
	for _, c := range []byte(v[5:]) {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func (resolver *postgresAdminStepUpActionResolver) resolveInvoiceAction(
	ctx context.Context,
	authorization *auth.Authorization,
	resourceType string,
	resourceRef string,
	rawBodyHash [sha256.Size]byte,
) (auth.AdminStepUpBinding, error) {
	if resourceType != adminInvoiceStepUpResourceType ||
		!validAdminStepUpInvoiceReference(resourceRef) {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}

	platformAllowed, merchantIDs :=
		adminStepUpPermissionScopes(
			authorization,
			adminInvoiceManualPermission,
		)
	var resourceID, merchantID string
	err := resolver.invoiceQueryer.QueryRow(ctx, `
		SELECT invoice.id::text, invoice.merchant_id::text
		FROM payments.invoices AS invoice
		WHERE invoice.invoice_no = $1
		  AND (
		    $2::boolean
		    OR invoice.merchant_id::text = ANY($3::text[])
		  )
	`, resourceRef, platformAllowed, merchantIDs).Scan(&resourceID, &merchantID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.AdminStepUpBinding{},
				auth.ErrAdminStepUpActionForbidden
		}
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	if !authorization.Allows(
		adminInvoiceManualPermission,
		&merchantID,
	) {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionForbidden
	}

	requestHash, err := auth.BuildAdminStepUpRequestHash(
		adminInvoiceResolveNoValidPaymentAction,
		resourceType,
		resourceID,
		adminInvoiceResolveNoValidPaymentMethod,
		adminInvoiceResolveNoValidPaymentRoute,
		rawBodyHash,
	)
	if err != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	return auth.AdminStepUpBinding{
		ActionCode:   adminInvoiceResolveNoValidPaymentAction,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		RequestHash:  requestHash,
	}, nil
}

func resolveMerchantCollectionAction(
	authorization *auth.Authorization,
	resourceType string,
	resourceRef string,
	rawBodyHash [sha256.Size]byte,
) (auth.AdminStepUpBinding, error) {
	if resourceType != adminMerchantCollectionResourceType ||
		resourceRef != adminMerchantCollectionReference {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}
	if !authorization.Allows(adminMerchantWritePermission, nil) {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionForbidden
	}
	requestHash, err := auth.BuildAdminStepUpRequestHash(
		adminMerchantCreateAction,
		adminMerchantCollectionResourceType,
		adminMerchantCollectionResourceID,
		adminMerchantCreateMethod,
		adminMerchantCreateRoute,
		rawBodyHash,
	)
	if err != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	return auth.AdminStepUpBinding{
		ActionCode:   adminMerchantCreateAction,
		ResourceType: adminMerchantCollectionResourceType,
		ResourceID:   adminMerchantCollectionResourceID,
		RequestHash:  requestHash,
	}, nil
}

func (resolver *postgresAdminStepUpActionResolver) resolveStoreCreateAction(
	ctx context.Context,
	authorization *auth.Authorization,
	resourceType string,
	resourceRef string,
	rawBodyHash [sha256.Size]byte,
) (auth.AdminStepUpBinding, error) {
	if resourceType != adminMerchantStepUpResourceType ||
		!validAdminStepUpMerchantReference(resourceRef) {
		return auth.AdminStepUpBinding{}, auth.ErrAdminStepUpActionInvalid
	}

	platformAllowed, merchantIDs, scopeErr := adminStepUpUUIDPermissionScopes(
		authorization,
		adminStoreWritePermission,
	)
	if scopeErr != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	var resourceID, merchantID string
	err := resolver.queryer.QueryRow(ctx, `
		SELECT merchant.id::text, merchant.id::text
		FROM merchant.merchants AS merchant
		WHERE merchant.merchant_no = $1
		  AND (
		    $2::boolean
		    OR merchant.id = ANY($3::uuid[])
		  )
	`, resourceRef, platformAllowed, merchantIDs).Scan(&resourceID, &merchantID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.AdminStepUpBinding{},
				auth.ErrAdminStepUpActionForbidden
		}
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	if !authorization.Allows(adminStoreWritePermission, &merchantID) {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionForbidden
	}

	requestHash, err := auth.BuildAdminStepUpRequestHash(
		adminStoreCreateAction,
		adminMerchantStepUpResourceType,
		resourceID,
		adminStoreCreateMethod,
		adminStoreCreateRoute,
		rawBodyHash,
	)
	if err != nil {
		return auth.AdminStepUpBinding{},
			auth.ErrAdminStepUpActionUnavailable
	}
	return auth.AdminStepUpBinding{
		ActionCode:   adminStoreCreateAction,
		ResourceType: adminMerchantStepUpResourceType,
		ResourceID:   resourceID,
		RequestHash:  requestHash,
	}, nil
}

func adminStepUpPermissionScopes(
	authorization *auth.Authorization,
	permission string,
) (bool, []string) {
	merchantIDs := make([]string, 0)
	for _, grant := range authorization.EffectivePermissions() {
		if grant.Permission != permission {
			continue
		}
		switch grant.Scope {
		case auth.PermissionGrantScopePlatform:
			return true, merchantIDs
		case auth.PermissionGrantScopeMerchant:
			merchantIDs = append(merchantIDs, grant.MerchantID)
		}
	}
	return false, merchantIDs
}

func adminStepUpUUIDPermissionScopes(
	authorization *auth.Authorization,
	permission string,
) (bool, []pgtype.UUID, error) {
	platformAllowed, merchantIDs := adminStepUpPermissionScopes(
		authorization,
		permission,
	)
	scopedUUIDs := make([]pgtype.UUID, 0, len(merchantIDs))
	for _, merchantID := range merchantIDs {
		var scopedUUID pgtype.UUID
		if err := scopedUUID.Scan(merchantID); err != nil ||
			!scopedUUID.Valid {
			return false, nil, auth.ErrAdminStepUpActionUnavailable
		}
		scopedUUIDs = append(scopedUUIDs, scopedUUID)
	}
	return platformAllowed, scopedUUIDs, nil
}

func validAdminStepUpMerchantReference(value string) bool {
	return validAdminStepUpPublicReference(value, "m_", 3, 32)
}

func validAdminStepUpPublicReference(
	value string,
	prefix string,
	minLength int,
	maxLength int,
) bool {
	if len(value) < minLength ||
		len(value) > maxLength ||
		len(value) <= len(prefix) ||
		value[:len(prefix)] != prefix {
		return false
	}
	suffix := value[len(prefix):]
	if !isAdminStepUpASCIILetterOrDigit(suffix[0]) ||
		!isAdminStepUpASCIILetterOrDigit(suffix[len(suffix)-1]) {
		return false
	}
	previousUnderscore := false
	for _, character := range []byte(suffix) {
		switch {
		case isAdminStepUpASCIILetterOrDigit(character):
			previousUnderscore = false
		case character == '_' && !previousUnderscore:
			previousUnderscore = true
		default:
			return false
		}
	}
	return true
}

func isAdminStepUpASCIILetterOrDigit(character byte) bool {
	return character >= 'a' && character <= 'z' ||
		character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9'
}

func validAdminStepUpInvoiceReference(value string) bool {
	if len(value) < 8 ||
		len(value) > 40 ||
		!strings.HasPrefix(value, "inv_") ||
		value != strings.TrimSpace(value) {
		return false
	}
	for _, character := range []byte(value) {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '_', character == '-':
		default:
			return false
		}
	}
	return true
}

func isNilAdminStepUpActionDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
