package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	testAdminStepUpUserID     = "019fab10-0000-7000-8000-000000000001"
	testAdminStepUpSessionID  = "019fab10-0000-7000-8000-000000000002"
	testAdminStepUpInvoiceID  = "019fab10-0000-7000-8000-000000000003"
	testAdminStepUpMerchantID = "019fab10-0000-7000-8000-000000000004"
	testAdminStepUpInvoiceNo  = "inv_01KSTEPUPTEST000000000001"
	testAdminStepUpMerchantNo = "m_STEPUPMERCHANT001"
	testOtherStepUpMerchantID = "019fab10-0000-7000-8000-000000000005"
)

type adminStepUpActionQueryerStub struct {
	row       pgx.Row
	calls     int
	statement string
	arguments []any
}

func (stub *adminStepUpActionQueryerStub) QueryRow(
	_ context.Context,
	statement string,
	arguments ...any,
) pgx.Row {
	stub.calls++
	stub.statement = statement
	stub.arguments = append([]any(nil), arguments...)
	return stub.row
}

type adminStepUpActionRowStub struct {
	resourceID string
	merchantID string
	err        error
}

func (row adminStepUpActionRowStub) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != 2 {
		return fmt.Errorf("unexpected destination count %d", len(destinations))
	}
	resource, resourceOK := destinations[0].(*string)
	merchant, merchantOK := destinations[1].(*string)
	if !resourceOK || !merchantOK {
		return errors.New("unexpected destination types")
	}
	*resource = row.resourceID
	*merchant = row.merchantID
	return nil
}

func TestPostgresAdminStepUpActionResolverBindsWitnessCredentialRotation(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{adminWitnessCredentialWritePermission},
		[]auth.PermissionGrant{{
			Permission: adminWitnessCredentialWritePermission,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := newPostgresAdminStepUpActionResolver(
		&adminStepUpActionQueryerStub{},
	)
	if err != nil {
		t.Fatal(err)
	}
	bodyHash := sha256.Sum256([]byte("credential-rotation-request"))
	binding, err := resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{
			UserID:        testAdminStepUpUserID,
			SessionID:     testAdminStepUpSessionID,
			Authorization: authorization,
		},
		adminWitnessCredentialRotateAction,
		adminWitnessCredentialResourceType,
		adminWitnessCredentialResourceRef,
		bodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	wantHash, err := auth.BuildAdminStepUpRequestHash(
		adminWitnessCredentialRotateAction,
		adminWitnessCredentialResourceType,
		adminWitnessCredentialResourceID,
		adminWitnessCredentialRotateMethod,
		adminWitnessCredentialRotateRoute,
		bodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding != (auth.AdminStepUpBinding{
		ActionCode:   adminWitnessCredentialRotateAction,
		ResourceType: adminWitnessCredentialResourceType,
		ResourceID:   adminWitnessCredentialResourceID,
		RequestHash:  wantHash,
	}) {
		t.Fatalf("unexpected binding: %#v", binding)
	}

	for _, test := range []struct {
		name          string
		authorization *auth.Authorization
		resourceType  string
		resourceRef   string
		want          error
	}{
		{name: "wrong type", authorization: authorization, resourceType: "STORE", resourceRef: adminWitnessCredentialResourceRef, want: auth.ErrAdminStepUpActionInvalid},
		{name: "wrong ref", authorization: authorization, resourceType: adminWitnessCredentialResourceType, resourceRef: adminWitnessCredentialResourceID, want: auth.ErrAdminStepUpActionInvalid},
		{name: "ungranted", authorization: mustTestAdminStepUpAuthorizationV2(t), resourceType: adminWitnessCredentialResourceType, resourceRef: adminWitnessCredentialResourceRef, want: auth.ErrAdminStepUpActionForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, resolveErr := resolveWitnessCredentialRotationAction(
				test.authorization,
				test.resourceType,
				test.resourceRef,
				bodyHash,
			)
			if !errors.Is(resolveErr, test.want) {
				t.Fatalf("error = %v; want %v", resolveErr, test.want)
			}
		})
	}
}

func mustTestAdminStepUpAuthorizationV2(t *testing.T) *auth.Authorization {
	t.Helper()
	authorization, err := auth.NewAuthorization(
		[]string{adminWitnessCredentialWritePermission},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	return authorization
}

func TestPostgresAdminStepUpActionResolverResolvesScopedInvoice(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{adminInvoiceManualPermission},
		[]auth.PermissionGrant{{
			Permission: adminInvoiceManualPermission,
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: testAdminStepUpMerchantID,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	queryer := &adminStepUpActionQueryerStub{
		row: adminStepUpActionRowStub{
			resourceID: testAdminStepUpInvoiceID,
			merchantID: testAdminStepUpMerchantID,
		},
	}
	resolver, err := newPostgresAdminStepUpActionResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}
	rawBodyHash := sha256.Sum256([]byte(
		`{"expected_invoice_version":"2","reason":"verified no payment"}`,
	))
	binding, err := resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{
			UserID:        testAdminStepUpUserID,
			SessionID:     testAdminStepUpSessionID,
			Authorization: authorization,
		},
		adminInvoiceResolveNoValidPaymentAction,
		adminInvoiceStepUpResourceType,
		testAdminStepUpInvoiceNo,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	expectedHash, err := auth.BuildAdminStepUpRequestHash(
		adminInvoiceResolveNoValidPaymentAction,
		adminInvoiceStepUpResourceType,
		testAdminStepUpInvoiceID,
		adminInvoiceResolveNoValidPaymentMethod,
		adminInvoiceResolveNoValidPaymentRoute,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding.ActionCode != adminInvoiceResolveNoValidPaymentAction ||
		binding.ResourceType != adminInvoiceStepUpResourceType ||
		binding.ResourceID != testAdminStepUpInvoiceID ||
		binding.RequestHash != expectedHash {
		t.Fatalf("unexpected binding %#v", binding)
	}
	if queryer.calls != 1 ||
		len(queryer.arguments) != 3 ||
		queryer.arguments[0] != testAdminStepUpInvoiceNo ||
		queryer.arguments[1] != false {
		t.Fatalf(
			"query calls=%d args=%#v",
			queryer.calls,
			queryer.arguments,
		)
	}
	merchantIDs, ok := queryer.arguments[2].([]string)
	if !ok ||
		len(merchantIDs) != 1 ||
		merchantIDs[0] != testAdminStepUpMerchantID ||
		!strings.Contains(queryer.statement, "$2::boolean") ||
		!strings.Contains(
			queryer.statement,
			"invoice.merchant_id::text = ANY($3::text[])",
		) {
		t.Fatalf(
			"authorization was not embedded in SQL: statement=%q args=%#v",
			queryer.statement,
			queryer.arguments,
		)
	}
}

func TestPostgresAdminStepUpActionResolverResolvesMerchantCollection(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{adminMerchantWritePermission},
		[]auth.PermissionGrant{{
			Permission: adminMerchantWritePermission,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	queryer := &adminStepUpActionQueryerStub{
		row: adminStepUpActionRowStub{
			err: errors.New("merchant collection must not query PostgreSQL"),
		},
	}
	resolver, err := newPostgresAdminStepUpActionResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}
	rawBodyHash := sha256.Sum256([]byte(
		`{"name":"Example merchant","default_pricing_currency":"USDT"}`,
	))
	binding, err := resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{
			UserID:        testAdminStepUpUserID,
			SessionID:     testAdminStepUpSessionID,
			Authorization: authorization,
		},
		adminMerchantCreateAction,
		adminMerchantCollectionResourceType,
		adminMerchantCollectionReference,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	expectedHash, err := auth.BuildAdminStepUpRequestHash(
		adminMerchantCreateAction,
		adminMerchantCollectionResourceType,
		adminMerchantCollectionResourceID,
		adminMerchantCreateMethod,
		adminMerchantCreateRoute,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding.ActionCode != adminMerchantCreateAction ||
		binding.ResourceType != adminMerchantCollectionResourceType ||
		binding.ResourceID !=
			"bb05e80a-6b7e-4bda-967e-176c350c3046" ||
		binding.RequestHash != expectedHash {
		t.Fatalf("unexpected binding %#v", binding)
	}
	if queryer.calls != 0 {
		t.Fatalf("merchant collection made %d database queries", queryer.calls)
	}
}

func TestPostgresAdminStepUpActionResolverMerchantCollectionPermissionMatrix(
	t *testing.T,
) {
	tests := []struct {
		name         string
		grants       []auth.PermissionGrant
		resourceType string
		resourceRef  string
		wantErr      error
	}{
		{
			name: "platform merchant write",
			grants: []auth.PermissionGrant{{
				Permission: adminMerchantWritePermission,
				Scope:      auth.PermissionGrantScopePlatform,
			}},
			resourceType: adminMerchantCollectionResourceType,
			resourceRef:  adminMerchantCollectionReference,
		},
		{
			name: "merchant scoped merchant write is not platform authority",
			grants: []auth.PermissionGrant{{
				Permission: adminMerchantWritePermission,
				Scope:      auth.PermissionGrantScopeMerchant,
				MerchantID: testAdminStepUpMerchantID,
			}},
			resourceType: adminMerchantCollectionResourceType,
			resourceRef:  adminMerchantCollectionReference,
			wantErr:      auth.ErrAdminStepUpActionForbidden,
		},
		{
			name:         "no merchant write grant",
			resourceType: adminMerchantCollectionResourceType,
			resourceRef:  adminMerchantCollectionReference,
			wantErr:      auth.ErrAdminStepUpActionForbidden,
		},
		{
			name: "resource type cannot be substituted",
			grants: []auth.PermissionGrant{{
				Permission: adminMerchantWritePermission,
				Scope:      auth.PermissionGrantScopePlatform,
			}},
			resourceType: adminMerchantStepUpResourceType,
			resourceRef:  adminMerchantCollectionReference,
			wantErr:      auth.ErrAdminStepUpActionInvalid,
		},
		{
			name: "collection reference is exact",
			grants: []auth.PermissionGrant{{
				Permission: adminMerchantWritePermission,
				Scope:      auth.PermissionGrantScopePlatform,
			}},
			resourceType: adminMerchantCollectionResourceType,
			resourceRef:  "merchant_collection ",
			wantErr:      auth.ErrAdminStepUpActionInvalid,
		},
		{
			name: "merchant public reference is not the collection",
			grants: []auth.PermissionGrant{{
				Permission: adminMerchantWritePermission,
				Scope:      auth.PermissionGrantScopePlatform,
			}},
			resourceType: adminMerchantCollectionResourceType,
			resourceRef:  testAdminStepUpMerchantNo,
			wantErr:      auth.ErrAdminStepUpActionInvalid,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authorization, err := auth.NewAuthorization(
				[]string{adminMerchantWritePermission},
				test.grants,
			)
			if err != nil {
				t.Fatal(err)
			}
			queryer := &adminStepUpActionQueryerStub{
				row: adminStepUpActionRowStub{
					err: errors.New("unexpected query"),
				},
			}
			resolver, err := newPostgresAdminStepUpActionResolver(queryer)
			if err != nil {
				t.Fatal(err)
			}
			binding, resolveErr := resolver.ResolveAdminStepUpAction(
				context.Background(),
				auth.AdminRequestPrincipal{
					UserID:        testAdminStepUpUserID,
					SessionID:     testAdminStepUpSessionID,
					Authorization: authorization,
				},
				adminMerchantCreateAction,
				test.resourceType,
				test.resourceRef,
				sha256.Sum256([]byte("{}")),
			)
			if !errors.Is(resolveErr, test.wantErr) ||
				queryer.calls != 0 {
				t.Fatalf(
					"binding=%#v error=%v calls=%d; want error=%v",
					binding,
					resolveErr,
					queryer.calls,
					test.wantErr,
				)
			}
			if test.wantErr != nil &&
				binding != (auth.AdminStepUpBinding{}) {
				t.Fatalf("forbidden action exposed binding %#v", binding)
			}
		})
	}
}

func TestPostgresAdminStepUpActionResolverResolvesScopedStoreCreate(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{adminStoreWritePermission},
		[]auth.PermissionGrant{{
			Permission: adminStoreWritePermission,
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: testAdminStepUpMerchantID,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	queryer := &adminStepUpActionQueryerStub{
		row: adminStepUpActionRowStub{
			resourceID: testAdminStepUpMerchantID,
			merchantID: testAdminStepUpMerchantID,
		},
	}
	resolver, err := newPostgresAdminStepUpActionResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}
	rawBodyHash := sha256.Sum256([]byte(
		`{"name":"Example store","domain":"shop.example.com"}`,
	))
	binding, err := resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{
			UserID:        testAdminStepUpUserID,
			SessionID:     testAdminStepUpSessionID,
			Authorization: authorization,
		},
		adminStoreCreateAction,
		adminMerchantStepUpResourceType,
		testAdminStepUpMerchantNo,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	expectedHash, err := auth.BuildAdminStepUpRequestHash(
		adminStoreCreateAction,
		adminMerchantStepUpResourceType,
		testAdminStepUpMerchantID,
		adminStoreCreateMethod,
		adminStoreCreateRoute,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding.ActionCode != adminStoreCreateAction ||
		binding.ResourceType != adminMerchantStepUpResourceType ||
		binding.ResourceID != testAdminStepUpMerchantID ||
		binding.RequestHash != expectedHash {
		t.Fatalf("unexpected binding %#v", binding)
	}
	if queryer.calls != 1 ||
		len(queryer.arguments) != 3 ||
		queryer.arguments[0] != testAdminStepUpMerchantNo ||
		queryer.arguments[1] != false {
		t.Fatalf(
			"query calls=%d args=%#v",
			queryer.calls,
			queryer.arguments,
		)
	}
	merchantIDs, ok := queryer.arguments[2].([]pgtype.UUID)
	expectedMerchantID := mustAdminStepUpTestUUID(
		t,
		testAdminStepUpMerchantID,
	)
	if !ok ||
		len(merchantIDs) != 1 ||
		merchantIDs[0] != expectedMerchantID ||
		!strings.Contains(
			queryer.statement,
			"merchant.merchant_no = $1",
		) ||
		!strings.Contains(
			queryer.statement,
			"FROM merchant.merchants AS merchant",
		) ||
		!strings.Contains(queryer.statement, "$2::boolean") ||
		!strings.Contains(
			queryer.statement,
			"merchant.id = ANY($3::uuid[])",
		) {
		t.Fatalf(
			"authorization was not embedded in SQL: statement=%q args=%#v",
			queryer.statement,
			queryer.arguments,
		)
	}
}

func TestPostgresAdminStepUpActionResolverStoreCreatePermissionMatrix(
	t *testing.T,
) {
	tests := []struct {
		name              string
		grants            []auth.PermissionGrant
		row               pgx.Row
		wantErr           error
		wantPlatformScope bool
		wantMerchantIDs   []string
	}{
		{
			name: "platform store write",
			grants: []auth.PermissionGrant{{
				Permission: adminStoreWritePermission,
				Scope:      auth.PermissionGrantScopePlatform,
			}},
			row: adminStepUpActionRowStub{
				resourceID: testAdminStepUpMerchantID,
				merchantID: testAdminStepUpMerchantID,
			},
			wantPlatformScope: true,
		},
		{
			name: "matching merchant store write",
			grants: []auth.PermissionGrant{{
				Permission: adminStoreWritePermission,
				Scope:      auth.PermissionGrantScopeMerchant,
				MerchantID: testAdminStepUpMerchantID,
			}},
			row: adminStepUpActionRowStub{
				resourceID: testAdminStepUpMerchantID,
				merchantID: testAdminStepUpMerchantID,
			},
			wantMerchantIDs: []string{testAdminStepUpMerchantID},
		},
		{
			name: "different merchant is concealed",
			grants: []auth.PermissionGrant{{
				Permission: adminStoreWritePermission,
				Scope:      auth.PermissionGrantScopeMerchant,
				MerchantID: testOtherStepUpMerchantID,
			}},
			row:             adminStepUpActionRowStub{err: pgx.ErrNoRows},
			wantErr:         auth.ErrAdminStepUpActionForbidden,
			wantMerchantIDs: []string{testOtherStepUpMerchantID},
		},
		{
			name:    "no store write grant is concealed",
			row:     adminStepUpActionRowStub{err: pgx.ErrNoRows},
			wantErr: auth.ErrAdminStepUpActionForbidden,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authorization, err := auth.NewAuthorization(
				[]string{adminStoreWritePermission},
				test.grants,
			)
			if err != nil {
				t.Fatal(err)
			}
			queryer := &adminStepUpActionQueryerStub{row: test.row}
			resolver, err := newPostgresAdminStepUpActionResolver(queryer)
			if err != nil {
				t.Fatal(err)
			}
			binding, resolveErr := resolver.ResolveAdminStepUpAction(
				context.Background(),
				auth.AdminRequestPrincipal{
					UserID:        testAdminStepUpUserID,
					SessionID:     testAdminStepUpSessionID,
					Authorization: authorization,
				},
				adminStoreCreateAction,
				adminMerchantStepUpResourceType,
				testAdminStepUpMerchantNo,
				sha256.Sum256([]byte("{}")),
			)
			if !errors.Is(resolveErr, test.wantErr) ||
				queryer.calls != 1 {
				t.Fatalf(
					"binding=%#v error=%v calls=%d; want error=%v",
					binding,
					resolveErr,
					queryer.calls,
					test.wantErr,
				)
			}
			if test.wantErr != nil &&
				binding != (auth.AdminStepUpBinding{}) {
				t.Fatalf("forbidden action exposed binding %#v", binding)
			}
			if queryer.arguments[1] != test.wantPlatformScope {
				t.Fatalf(
					"platform scope=%#v; want %t",
					queryer.arguments[1],
					test.wantPlatformScope,
				)
			}
			merchantIDs, ok := queryer.arguments[2].([]pgtype.UUID)
			wantMerchantIDs := make([]pgtype.UUID, 0, len(test.wantMerchantIDs))
			for _, merchantID := range test.wantMerchantIDs {
				wantMerchantIDs = append(
					wantMerchantIDs,
					mustAdminStepUpTestUUID(t, merchantID),
				)
			}
			if !ok ||
				fmt.Sprint(merchantIDs) != fmt.Sprint(wantMerchantIDs) {
				t.Fatalf(
					"merchant scopes=%#v; want %#v",
					queryer.arguments[2],
					wantMerchantIDs,
				)
			}
		})
	}
}

func TestPostgresAdminStepUpActionResolverRejectsInvalidOrUnscopedTargets(
	t *testing.T,
) {
	emptyAuthorization, err := auth.NewAuthorization(
		[]string{adminInvoiceManualPermission},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	rawBodyHash := sha256.Sum256([]byte("{}"))
	tests := []struct {
		name         string
		action       string
		resourceType string
		resourceRef  string
		row          pgx.Row
		wantErr      error
		wantCalls    int
	}{
		{
			name:         "unknown action",
			action:       "wallet.enable",
			resourceType: adminInvoiceStepUpResourceType,
			resourceRef:  testAdminStepUpInvoiceNo,
			row:          adminStepUpActionRowStub{},
			wantErr:      auth.ErrAdminStepUpActionInvalid,
		},
		{
			name:         "wrong resource type",
			action:       adminInvoiceResolveNoValidPaymentAction,
			resourceType: "WALLET",
			resourceRef:  testAdminStepUpInvoiceNo,
			row:          adminStepUpActionRowStub{},
			wantErr:      auth.ErrAdminStepUpActionInvalid,
		},
		{
			name:         "malformed public reference",
			action:       adminInvoiceResolveNoValidPaymentAction,
			resourceType: adminInvoiceStepUpResourceType,
			resourceRef:  "../invoice",
			row:          adminStepUpActionRowStub{},
			wantErr:      auth.ErrAdminStepUpActionInvalid,
		},
		{
			name:         "store create wrong resource type",
			action:       adminStoreCreateAction,
			resourceType: adminMerchantCollectionResourceType,
			resourceRef:  testAdminStepUpMerchantNo,
			row:          adminStepUpActionRowStub{},
			wantErr:      auth.ErrAdminStepUpActionInvalid,
		},
		{
			name:         "store create malformed merchant reference",
			action:       adminStoreCreateAction,
			resourceType: adminMerchantStepUpResourceType,
			resourceRef:  "m_cross-tenant",
			row:          adminStepUpActionRowStub{},
			wantErr:      auth.ErrAdminStepUpActionInvalid,
		},
		{
			name:         "unknown invoice",
			action:       adminInvoiceResolveNoValidPaymentAction,
			resourceType: adminInvoiceStepUpResourceType,
			resourceRef:  testAdminStepUpInvoiceNo,
			row:          adminStepUpActionRowStub{err: pgx.ErrNoRows},
			wantErr:      auth.ErrAdminStepUpActionForbidden,
			wantCalls:    1,
		},
		{
			name:         "query unavailable",
			action:       adminInvoiceResolveNoValidPaymentAction,
			resourceType: adminInvoiceStepUpResourceType,
			resourceRef:  testAdminStepUpInvoiceNo,
			row:          adminStepUpActionRowStub{err: errors.New("database unavailable")},
			wantErr:      auth.ErrAdminStepUpActionUnavailable,
			wantCalls:    1,
		},
		{
			name:         "merchant permission denied",
			action:       adminInvoiceResolveNoValidPaymentAction,
			resourceType: adminInvoiceStepUpResourceType,
			resourceRef:  testAdminStepUpInvoiceNo,
			row: adminStepUpActionRowStub{
				resourceID: testAdminStepUpInvoiceID,
				merchantID: testAdminStepUpMerchantID,
			},
			wantErr:   auth.ErrAdminStepUpActionForbidden,
			wantCalls: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &adminStepUpActionQueryerStub{row: test.row}
			resolver, err := newPostgresAdminStepUpActionResolver(queryer)
			if err != nil {
				t.Fatal(err)
			}
			binding, resolveErr := resolver.ResolveAdminStepUpAction(
				context.Background(),
				auth.AdminRequestPrincipal{
					UserID:        testAdminStepUpUserID,
					SessionID:     testAdminStepUpSessionID,
					Authorization: emptyAuthorization,
				},
				test.action,
				test.resourceType,
				test.resourceRef,
				rawBodyHash,
			)
			if !errors.Is(resolveErr, test.wantErr) ||
				binding != (auth.AdminStepUpBinding{}) ||
				queryer.calls != test.wantCalls {
				t.Fatalf(
					"binding=%#v error=%v calls=%d; want error=%v calls=%d",
					binding,
					resolveErr,
					queryer.calls,
					test.wantErr,
					test.wantCalls,
				)
			}
		})
	}
}

func TestPostgresAdminStepUpActionResolverUsesPlatformScopeInSQL(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{adminInvoiceManualPermission},
		[]auth.PermissionGrant{{
			Permission: adminInvoiceManualPermission,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	queryer := &adminStepUpActionQueryerStub{
		row: adminStepUpActionRowStub{
			resourceID: testAdminStepUpInvoiceID,
			merchantID: testAdminStepUpMerchantID,
		},
	}
	resolver, err := newPostgresAdminStepUpActionResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}

	_, err = resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{
			UserID:        testAdminStepUpUserID,
			SessionID:     testAdminStepUpSessionID,
			Authorization: authorization,
		},
		adminInvoiceResolveNoValidPaymentAction,
		adminInvoiceStepUpResourceType,
		testAdminStepUpInvoiceNo,
		sha256.Sum256([]byte("{}")),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(queryer.arguments) != 3 || queryer.arguments[1] != true {
		t.Fatalf("platform scope was not passed to SQL: %#v", queryer.arguments)
	}
	merchantIDs, ok := queryer.arguments[2].([]string)
	if !ok || len(merchantIDs) != 0 {
		t.Fatalf("unexpected merchant scopes: %#v", queryer.arguments[2])
	}
}

func TestWebhookEndpointStepUpUsesExecuteOnlyResolver(t *testing.T) {
	a, err := auth.NewAuthorization([]string{adminStoreWritePermission}, []auth.PermissionGrant{{Permission: adminStoreWritePermission, Scope: auth.PermissionGrantScopePlatform}})
	if err != nil {
		t.Fatal(err)
	}
	q := &adminStepUpActionQueryerStub{row: adminStepUpActionRowStub{resourceID: testAdminStepUpInvoiceID, merchantID: testAdminStepUpMerchantID}}
	r, _ := newPostgresAdminStepUpActionResolver(q)
	_, err = r.ResolveAdminStepUpAction(context.Background(), auth.AdminRequestPrincipal{Authorization: a}, adminWebhookVerifyAction, adminWebhookResourceType, "m_alpha/s_main/whep_01KABCDEFGHJKMNPQRSTVWXYZ", sha256.Sum256([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q.statement, "webhook.resolve_endpoint_step_up_v1") || strings.Contains(q.statement, "JOIN webhook.endpoints") {
		t.Fatalf("unsafe endpoint resolution SQL: %s", q.statement)
	}
}

func TestPostgresAdminStepUpActionResolverConcealsAbsentAndUnauthorizedInvoices(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{adminInvoiceManualPermission},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	resolverInputs := []struct {
		name string
		row  pgx.Row
	}{
		{
			name: "absent",
			row:  adminStepUpActionRowStub{err: pgx.ErrNoRows},
		},
		{
			name: "outside authorized scope",
			row:  adminStepUpActionRowStub{err: pgx.ErrNoRows},
		},
	}
	for _, input := range resolverInputs {
		t.Run(input.name, func(t *testing.T) {
			queryer := &adminStepUpActionQueryerStub{row: input.row}
			resolver, constructErr :=
				newPostgresAdminStepUpActionResolver(queryer)
			if constructErr != nil {
				t.Fatal(constructErr)
			}
			binding, resolveErr := resolver.ResolveAdminStepUpAction(
				context.Background(),
				auth.AdminRequestPrincipal{
					UserID:        testAdminStepUpUserID,
					SessionID:     testAdminStepUpSessionID,
					Authorization: authorization,
				},
				adminInvoiceResolveNoValidPaymentAction,
				adminInvoiceStepUpResourceType,
				testAdminStepUpInvoiceNo,
				sha256.Sum256([]byte("{}")),
			)
			if binding != (auth.AdminStepUpBinding{}) ||
				!errors.Is(
					resolveErr,
					auth.ErrAdminStepUpActionForbidden,
				) {
				t.Fatalf("binding=%#v error=%v", binding, resolveErr)
			}
			if len(queryer.arguments) != 3 ||
				queryer.arguments[1] != false {
				t.Fatalf("unexpected authorization args: %#v", queryer.arguments)
			}
			merchantIDs, ok := queryer.arguments[2].([]string)
			if !ok || len(merchantIDs) != 0 {
				t.Fatalf(
					"unexpected merchant scopes: %#v",
					queryer.arguments[2],
				)
			}
		})
	}
}

func TestPostgresAdminStepUpActionResolverConstructionFailsClosed(
	t *testing.T,
) {
	var typedNil *adminStepUpActionQueryerStub
	for _, queryer := range []adminStepUpActionRowQuerier{nil, typedNil} {
		resolver, err := newPostgresAdminStepUpActionResolver(queryer)
		if resolver != nil ||
			!errors.Is(err, auth.ErrAdminStepUpActionUnavailable) {
			t.Fatalf("resolver=%#v error=%v", resolver, err)
		}
	}
}

func TestValidAdminStepUpInvoiceReference(t *testing.T) {
	for _, value := range []string{
		testAdminStepUpInvoiceNo,
		"inv_12345678",
		"inv_ABC-def_123",
	} {
		if !validAdminStepUpInvoiceReference(value) {
			t.Fatalf("valid reference rejected: %q", value)
		}
	}
	for _, value := range []string{
		"",
		"inv_1",
		"INV_12345678",
		" inv_12345678",
		"inv_12345678 ",
		"inv_1234/5678",
		"inv_1234.5678",
		"inv_界12345678",
	} {
		if validAdminStepUpInvoiceReference(value) {
			t.Fatalf("invalid reference accepted: %q", value)
		}
	}
}

func TestValidAdminStepUpMerchantReference(t *testing.T) {
	for _, value := range []string{
		testAdminStepUpMerchantNo,
		"m_a",
		"m_ABC_123",
	} {
		if !validAdminStepUpMerchantReference(value) {
			t.Fatalf("valid reference rejected: %q", value)
		}
	}
	for _, value := range []string{
		"",
		"m_",
		"M_merchant",
		" m_merchant",
		"m_merchant ",
		"m__merchant",
		"m_merchant_",
		"m_cross-tenant",
		"m_cross.tenant",
		"m_界merchant",
		"m_1234567890123456789012345678901",
	} {
		if validAdminStepUpMerchantReference(value) {
			t.Fatalf("invalid reference accepted: %q", value)
		}
	}
}

func mustAdminStepUpTestUUID(t *testing.T, value string) pgtype.UUID {
	t.Helper()
	var result pgtype.UUID
	if err := result.Scan(value); err != nil || !result.Valid {
		t.Fatalf("invalid test UUID %q: %v", value, err)
	}
	return result
}
