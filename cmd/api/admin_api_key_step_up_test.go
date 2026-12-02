package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	testAdminAPIKeyStepUpStoreID = "019fab10-0000-7000-8000-000000000006"
	testAdminStepUpAPIKeyID      = "019fab10-0000-7000-8000-000000000007"
	testAdminStepUpStoreNo       = "s_STEPUPSTORE001"
	testAdminStepUpKeyID         = "w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567"
)

func TestPostgresAdminStepUpActionResolverBindsAPIKeyCreateToStore(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{adminAPIKeyCreatePermission},
		[]auth.PermissionGrant{{
			Permission: adminAPIKeyCreatePermission,
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: testAdminStepUpMerchantID,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	queryer := &adminStepUpActionQueryerStub{
		row: adminStepUpActionRowStub{
			resourceID: testAdminAPIKeyStepUpStoreID,
			merchantID: testAdminStepUpMerchantID,
		},
	}
	resolver, err := newPostgresAdminStepUpActionResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}
	rawBodyHash := sha256.Sum256([]byte(
		`{"permissions":["payment_intent.create"],"allowed_ips":[],"reason":"issue integration credential"}`,
	))
	binding, err := resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{
			UserID:        testAdminStepUpUserID,
			SessionID:     testAdminStepUpSessionID,
			Authorization: authorization,
		},
		adminAPIKeyCreateAction,
		adminStoreStepUpResourceType,
		testAdminStepUpMerchantNo+"/"+testAdminStepUpStoreNo,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	expectedHash, err := auth.BuildAdminStepUpRequestHash(
		adminAPIKeyCreateAction,
		adminStoreStepUpResourceType,
		testAdminAPIKeyStepUpStoreID,
		adminAPIKeyCreateMethod,
		adminAPIKeyCreateRoute,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding != (auth.AdminStepUpBinding{
		ActionCode:   adminAPIKeyCreateAction,
		ResourceType: adminStoreStepUpResourceType,
		ResourceID:   testAdminAPIKeyStepUpStoreID,
		RequestHash:  expectedHash,
	}) {
		t.Fatalf("unexpected binding %#v", binding)
	}
	if queryer.calls != 1 ||
		len(queryer.arguments) != 4 ||
		queryer.arguments[0] != testAdminStepUpMerchantNo ||
		queryer.arguments[1] != testAdminStepUpStoreNo ||
		queryer.arguments[2] != false {
		t.Fatalf("query calls=%d args=%#v", queryer.calls, queryer.arguments)
	}
	merchantIDs, ok := queryer.arguments[3].([]pgtype.UUID)
	if !ok ||
		fmt.Sprint(merchantIDs) != fmt.Sprint([]pgtype.UUID{
			mustAdminStepUpTestUUID(t, testAdminStepUpMerchantID),
		}) ||
		!strings.Contains(queryer.statement, "merchant.status = 'ACTIVE'") ||
		!strings.Contains(queryer.statement, "store.status = 'ACTIVE'") {
		t.Fatalf(
			"create scope or ACTIVE gate missing: statement=%q args=%#v",
			queryer.statement,
			queryer.arguments,
		)
	}
}

func TestPostgresAdminStepUpActionResolverBindsAPIKeyRevokeWithoutParentStateGate(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{adminAPIKeyRevokePermission},
		[]auth.PermissionGrant{{
			Permission: adminAPIKeyRevokePermission,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	queryer := &adminStepUpActionQueryerStub{
		row: adminStepUpActionRowStub{
			resourceID: testAdminStepUpAPIKeyID,
			merchantID: testAdminStepUpMerchantID,
		},
	}
	resolver, err := newPostgresAdminStepUpActionResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}
	rawBodyHash := sha256.Sum256([]byte(
		`{"expected_version":1,"reason":"credential exposure incident"}`,
	))
	resourceRef := strings.Join(
		[]string{
			testAdminStepUpMerchantNo,
			testAdminStepUpStoreNo,
			testAdminStepUpKeyID,
		},
		"/",
	)
	binding, err := resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{
			UserID:        testAdminStepUpUserID,
			SessionID:     testAdminStepUpSessionID,
			Authorization: authorization,
		},
		adminAPIKeyRevokeAction,
		adminAPIKeyStepUpResourceType,
		resourceRef,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	expectedHash, err := auth.BuildAdminStepUpRequestHash(
		adminAPIKeyRevokeAction,
		adminAPIKeyStepUpResourceType,
		testAdminStepUpAPIKeyID,
		adminAPIKeyRevokeMethod,
		adminAPIKeyRevokeRoute,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding != (auth.AdminStepUpBinding{
		ActionCode:   adminAPIKeyRevokeAction,
		ResourceType: adminAPIKeyStepUpResourceType,
		ResourceID:   testAdminStepUpAPIKeyID,
		RequestHash:  expectedHash,
	}) {
		t.Fatalf("unexpected binding %#v", binding)
	}
	if queryer.calls != 1 ||
		len(queryer.arguments) != 5 ||
		queryer.arguments[0] != testAdminStepUpMerchantNo ||
		queryer.arguments[1] != testAdminStepUpStoreNo ||
		queryer.arguments[2] != testAdminStepUpKeyID ||
		queryer.arguments[3] != true {
		t.Fatalf("query calls=%d args=%#v", queryer.calls, queryer.arguments)
	}
	if strings.Contains(queryer.statement, "merchant.status") ||
		strings.Contains(queryer.statement, "store.status") {
		t.Fatalf("revocation incorrectly depends on parent state: %q", queryer.statement)
	}
}

func TestPostgresAdminStepUpActionResolverRejectsMalformedAPIKeyTargets(
	t *testing.T,
) {
	authorization, err := auth.NewAuthorization(
		[]string{
			adminAPIKeyCreatePermission,
			adminAPIKeyRevokePermission,
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name         string
		action       string
		resourceType string
		resourceRef  string
	}{
		{
			name:         "create wrong resource type",
			action:       adminAPIKeyCreateAction,
			resourceType: adminAPIKeyStepUpResourceType,
			resourceRef: testAdminStepUpMerchantNo +
				"/" + testAdminStepUpStoreNo,
		},
		{
			name:         "revoke wrong resource type",
			action:       adminAPIKeyRevokeAction,
			resourceType: adminStoreStepUpResourceType,
			resourceRef: testAdminStepUpMerchantNo + "/" +
				testAdminStepUpStoreNo + "/" + testAdminStepUpKeyID,
		},
		{
			name:         "legacy key id",
			action:       adminAPIKeyRevokeAction,
			resourceType: adminAPIKeyStepUpResourceType,
			resourceRef: testAdminStepUpMerchantNo + "/" +
				testAdminStepUpStoreNo + "/key_live_legacy",
		},
		{
			name:         "uppercase base32",
			action:       adminAPIKeyRevokeAction,
			resourceType: adminAPIKeyStepUpResourceType,
			resourceRef: testAdminStepUpMerchantNo + "/" +
				testAdminStepUpStoreNo + "/" +
				"w2c_pk_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
		},
		{
			name:         "extra path component",
			action:       adminAPIKeyRevokeAction,
			resourceType: adminAPIKeyStepUpResourceType,
			resourceRef: testAdminStepUpMerchantNo + "/" +
				testAdminStepUpStoreNo + "/" + testAdminStepUpKeyID +
				"/revoke",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &adminStepUpActionQueryerStub{
				row: adminStepUpActionRowStub{
					err: errors.New("must not query malformed target"),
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
				test.action,
				test.resourceType,
				test.resourceRef,
				sha256.Sum256([]byte("{}")),
			)
			if !errors.Is(resolveErr, auth.ErrAdminStepUpActionInvalid) ||
				binding != (auth.AdminStepUpBinding{}) ||
				queryer.calls != 0 {
				t.Fatalf(
					"binding=%#v error=%v calls=%d",
					binding,
					resolveErr,
					queryer.calls,
				)
			}
		})
	}
}

func TestValidAdminStepUpAPIKeyReference(t *testing.T) {
	if !validAdminStepUpAPIKeyReference(testAdminStepUpKeyID) {
		t.Fatalf("valid API key reference rejected: %q", testAdminStepUpKeyID)
	}
	for _, value := range []string{
		"",
		"key_live_legacy",
		"w2c_pk_live_abcdefghijklmnopqrstuvwxyz23456",
		"w2c_pk_live_abcdefghijklmnopqrstuvwxyz2345678",
		"w2c_pk_live_abcdefghijklmnopqrstuvwx0189-_=+",
	} {
		if validAdminStepUpAPIKeyReference(value) {
			t.Fatalf("invalid API key reference accepted: %q", value)
		}
	}
}
