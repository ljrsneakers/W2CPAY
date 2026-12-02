package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const testAdminStepUpStoreID = "019fab10-0000-7000-8000-000000000006"

func TestAdminStepUpResolverBindsExactMerchantMutation(t *testing.T) {
	authorization, err := auth.NewAuthorization(
		[]string{adminMerchantWritePermission},
		[]auth.PermissionGrant{{
			Permission: adminMerchantWritePermission,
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
	resolver, _ := newPostgresAdminStepUpActionResolver(queryer)
	rawBodyHash := sha256.Sum256([]byte(
		`{"expected_version":1,"name":"Updated","reason":"reviewed"}`,
	))
	binding, err := resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{Authorization: authorization},
		adminMerchantUpdateAction,
		adminMerchantStepUpResourceType,
		testAdminStepUpMerchantNo,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	wantHash, err := auth.BuildAdminStepUpRequestHash(
		adminMerchantUpdateAction,
		adminMerchantStepUpResourceType,
		testAdminStepUpMerchantID,
		adminMerchantUpdateMethod,
		adminMerchantUpdateRoute,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding.ResourceID != testAdminStepUpMerchantID ||
		binding.ResourceType != adminMerchantStepUpResourceType ||
		binding.ActionCode != adminMerchantUpdateAction ||
		binding.RequestHash != wantHash {
		t.Fatalf("binding=%#v", binding)
	}
	if queryer.calls != 1 ||
		len(queryer.arguments) != 3 ||
		queryer.arguments[0] != testAdminStepUpMerchantNo ||
		queryer.arguments[1] != false ||
		!strings.Contains(queryer.statement, "merchant.id = ANY($3::uuid[])") {
		t.Fatalf(
			"calls=%d statement=%s args=%#v",
			queryer.calls,
			queryer.statement,
			queryer.arguments,
		)
	}
	ids, ok := queryer.arguments[2].([]pgtype.UUID)
	if !ok || len(ids) != 1 || !ids[0].Valid {
		t.Fatalf("scoped UUIDs=%#v", queryer.arguments[2])
	}
}

func TestAdminStepUpResolverRequiresPlatformForMerchantActivation(t *testing.T) {
	scoped, err := auth.NewAuthorization(
		[]string{adminMerchantWritePermission},
		[]auth.PermissionGrant{{
			Permission: adminMerchantWritePermission,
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
	resolver, _ := newPostgresAdminStepUpActionResolver(queryer)
	rawBodyHash := sha256.Sum256([]byte(
		`{"expected_version":1,"reason":"activate reviewed merchant"}`,
	))
	_, err = resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{Authorization: scoped},
		adminMerchantActivateAction,
		adminMerchantStepUpResourceType,
		testAdminStepUpMerchantNo,
		rawBodyHash,
	)
	if !errors.Is(err, auth.ErrAdminStepUpActionForbidden) ||
		queryer.calls != 0 {
		t.Fatalf("error=%v calls=%d", err, queryer.calls)
	}

	platform, err := auth.NewAuthorization(
		[]string{adminMerchantWritePermission},
		[]auth.PermissionGrant{{
			Permission: adminMerchantWritePermission,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{Authorization: platform},
		adminMerchantActivateAction,
		adminMerchantStepUpResourceType,
		testAdminStepUpMerchantNo,
		rawBodyHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	wantHash, _ := auth.BuildAdminStepUpRequestHash(
		adminMerchantActivateAction,
		adminMerchantStepUpResourceType,
		testAdminStepUpMerchantID,
		adminMerchantActivateMethod,
		adminMerchantActivateRoute,
		rawBodyHash,
	)
	if binding.RequestHash != wantHash || queryer.calls != 1 {
		t.Fatalf("binding=%#v calls=%d", binding, queryer.calls)
	}
}

func TestAdminStepUpResolverBindsCompoundStoreMutationReference(t *testing.T) {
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
	for _, test := range []struct {
		action string
		method string
		route  string
	}{
		{
			action: adminStoreUpdateAction,
			method: adminStoreUpdateMethod,
			route:  adminStoreUpdateRoute,
		},
		{
			action: adminStoreActivateAction,
			method: adminStoreActivateMethod,
			route:  adminStoreActivateRoute,
		},
	} {
		t.Run(test.action, func(t *testing.T) {
			queryer := &adminStepUpActionQueryerStub{
				row: adminStepUpActionRowStub{
					resourceID: testAdminStepUpStoreID,
					merchantID: testAdminStepUpMerchantID,
				},
			}
			resolver, _ := newPostgresAdminStepUpActionResolver(queryer)
			rawBodyHash := sha256.Sum256([]byte(test.action))
			binding, err := resolver.ResolveAdminStepUpAction(
				context.Background(),
				auth.AdminRequestPrincipal{Authorization: authorization},
				test.action,
				adminStoreStepUpResourceType,
				testAdminStepUpMerchantNo+"/s_MAIN",
				rawBodyHash,
			)
			if err != nil {
				t.Fatal(err)
			}
			wantHash, _ := auth.BuildAdminStepUpRequestHash(
				test.action,
				adminStoreStepUpResourceType,
				testAdminStepUpStoreID,
				test.method,
				test.route,
				rawBodyHash,
			)
			if binding.ResourceID != testAdminStepUpStoreID ||
				binding.RequestHash != wantHash {
				t.Fatalf("binding=%#v", binding)
			}
			if queryer.calls != 1 ||
				len(queryer.arguments) != 4 ||
				queryer.arguments[0] != testAdminStepUpMerchantNo ||
				queryer.arguments[1] != "s_MAIN" ||
				queryer.arguments[2] != false ||
				!strings.Contains(
					queryer.statement,
					"store.store_no = $2",
				) {
				t.Fatalf(
					"statement=%s args=%#v",
					queryer.statement,
					queryer.arguments,
				)
			}
		})
	}
}

func TestAdminStepUpResolverRejectsAmbiguousStoreReferences(t *testing.T) {
	authorization, err := auth.NewAuthorization(
		[]string{adminStoreWritePermission},
		[]auth.PermissionGrant{{
			Permission: adminStoreWritePermission,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	queryer := &adminStepUpActionQueryerStub{
		row: adminStepUpActionRowStub{
			resourceID: testAdminStepUpStoreID,
			merchantID: testAdminStepUpMerchantID,
		},
	}
	resolver, _ := newPostgresAdminStepUpActionResolver(queryer)
	for _, reference := range []string{
		"s_MAIN",
		testAdminStepUpMerchantNo + "//s_MAIN",
		testAdminStepUpMerchantNo + "/s_MAIN/extra",
		testAdminStepUpMerchantNo + "/m_wrong",
		"m_bad/" + strings.Repeat("s", 40),
	} {
		_, err := resolver.ResolveAdminStepUpAction(
			context.Background(),
			auth.AdminRequestPrincipal{Authorization: authorization},
			adminStoreUpdateAction,
			adminStoreStepUpResourceType,
			reference,
			sha256.Sum256([]byte("body")),
		)
		if !errors.Is(err, auth.ErrAdminStepUpActionInvalid) {
			t.Fatalf("reference=%q error=%v", reference, err)
		}
	}
	if queryer.calls != 0 {
		t.Fatalf("ambiguous references queried PostgreSQL %d times", queryer.calls)
	}
}

func TestAdminStepUpResolverHidesCrossTenantStoreAsForbidden(t *testing.T) {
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
		row: adminStepUpActionRowStub{err: pgx.ErrNoRows},
	}
	resolver, _ := newPostgresAdminStepUpActionResolver(queryer)
	_, err = resolver.ResolveAdminStepUpAction(
		context.Background(),
		auth.AdminRequestPrincipal{Authorization: authorization},
		adminStoreActivateAction,
		adminStoreStepUpResourceType,
		testAdminStepUpMerchantNo+"/s_OTHER_TENANT",
		sha256.Sum256([]byte("activation body")),
	)
	if !errors.Is(err, auth.ErrAdminStepUpActionForbidden) ||
		queryer.calls != 1 {
		t.Fatalf("error=%v calls=%d", err, queryer.calls)
	}
}
