package tenant

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	testMerchantA = "019fa812-1234-7123-8123-1234567890ab"
	testMerchantB = "019fa812-1234-7123-8123-1234567890ac"
)

type repositoryStub struct {
	listMerchants func(
		context.Context,
		AuthorizationScope,
		string,
		int,
	) ([]Merchant, error)
	getMerchant func(
		context.Context,
		AuthorizationScope,
		string,
	) (Merchant, error)
	listStores func(
		context.Context,
		AuthorizationScope,
		string,
		string,
		int,
	) ([]Store, error)
	getStore func(
		context.Context,
		AuthorizationScope,
		string,
		string,
	) (Store, error)
	listAPIKeys func(
		context.Context,
		AuthorizationScope,
		string,
		string,
		string,
		int,
	) ([]APIKeyMetadata, error)
	getAPIKey func(
		context.Context,
		AuthorizationScope,
		string,
		string,
		string,
	) (APIKeyMetadata, error)
}

func (stub *repositoryStub) ListMerchants(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
) ([]Merchant, error) {
	if stub.listMerchants == nil {
		panic("unexpected ListMerchants")
	}
	return stub.listMerchants(ctx, scope, after, fetchLimit)
}

func (stub *repositoryStub) GetMerchant(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
) (Merchant, error) {
	if stub.getMerchant == nil {
		panic("unexpected GetMerchant")
	}
	return stub.getMerchant(ctx, scope, merchantNo)
}

func (stub *repositoryStub) ListStores(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	after string,
	fetchLimit int,
) ([]Store, error) {
	if stub.listStores == nil {
		panic("unexpected ListStores")
	}
	return stub.listStores(ctx, scope, merchantNo, after, fetchLimit)
}

func (stub *repositoryStub) GetStore(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	storeNo string,
) (Store, error) {
	if stub.getStore == nil {
		panic("unexpected GetStore")
	}
	return stub.getStore(ctx, scope, merchantNo, storeNo)
}

func (stub *repositoryStub) ListAPIKeys(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	storeNo string,
	after string,
	fetchLimit int,
) ([]APIKeyMetadata, error) {
	if stub.listAPIKeys == nil {
		panic("unexpected ListAPIKeys")
	}
	return stub.listAPIKeys(
		ctx,
		scope,
		merchantNo,
		storeNo,
		after,
		fetchLimit,
	)
}

func (stub *repositoryStub) GetAPIKey(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	storeNo string,
	keyID string,
) (APIKeyMetadata, error) {
	if stub.getAPIKey == nil {
		panic("unexpected GetAPIKey")
	}
	return stub.getAPIKey(ctx, scope, merchantNo, storeNo, keyID)
}

func TestListMerchantsExtractsExactScopeAndPaginates(t *testing.T) {
	t.Parallel()

	items := make([]Merchant, DefaultListLimit+1)
	now := time.Date(2026, 7, 29, 1, 2, 3, 0, time.UTC)
	for index := range items {
		items[index] = Merchant{
			MerchantNo: fmt.Sprintf("m_%03d", index),
			Name:       "Test Merchant",
			Status:     "ACTIVE",
			Version:    1,
			Timezone:   "UTC",
			DefaultPricingCurrency: Currency{
				Code: "USD",
				Kind: "FIAT",
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
	}
	repository := &repositoryStub{
		listMerchants: func(
			_ context.Context,
			scope AuthorizationScope,
			after string,
			fetchLimit int,
		) ([]Merchant, error) {
			if scope.PlatformAllowed {
				t.Fatal("merchant scope widened to Platform")
			}
			if !scope.trusted {
				t.Fatal("service did not seal authorization scope")
			}
			if want := []string{testMerchantA}; !reflect.DeepEqual(
				scope.MerchantIDs,
				want,
			) {
				t.Fatalf("MerchantIDs = %#v; want %#v", scope.MerchantIDs, want)
			}
			if after != "" {
				t.Fatalf("after = %q; want empty", after)
			}
			if fetchLimit != DefaultListLimit+1 {
				t.Fatalf(
					"fetch limit = %d; want %d",
					fetchLimit,
					DefaultListLimit+1,
				)
			}
			return items, nil
		},
	}
	service, err := NewService(repository)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	authorization := mustAuthorization(t, []auth.PermissionGrant{
		{
			Permission: "store.read",
			Scope:      auth.PermissionGrantScopePlatform,
		},
		{
			Permission: "merchant.read",
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: testMerchantA,
		},
	})

	page, err := service.ListMerchants(
		context.Background(),
		authorization,
		ListOptions{},
	)
	if err != nil {
		t.Fatalf("ListMerchants: %v", err)
	}
	if len(page.Items) != DefaultListLimit {
		t.Fatalf("items = %d; want %d", len(page.Items), DefaultListLimit)
	}
	if page.NextCursor != "m_049" {
		t.Fatalf("NextCursor = %q; want m_049", page.NextCursor)
	}
}

func TestPermissionScopeSupportsPlatformAndDeduplicatesMerchants(t *testing.T) {
	t.Parallel()

	authorization := mustAuthorization(t, []auth.PermissionGrant{
		{
			Permission: "api_key.read",
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: testMerchantB,
		},
		{
			Permission: "api_key.read",
			Scope:      auth.PermissionGrantScopePlatform,
		},
		{
			Permission: "api_key.read",
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: testMerchantA,
		},
	})
	scope, err := permissionScope(authorization, "api_key.read")
	if err != nil {
		t.Fatalf("permissionScope: %v", err)
	}
	if !scope.PlatformAllowed {
		t.Fatal("PlatformAllowed = false; want true")
	}
	if !scope.trusted {
		t.Fatal("authorization scope is not sealed")
	}
	if want := []string{testMerchantA, testMerchantB}; !reflect.DeepEqual(
		scope.MerchantIDs,
		want,
	) {
		t.Fatalf("MerchantIDs = %#v; want %#v", scope.MerchantIDs, want)
	}
}

func TestServiceRejectsMissingExactPermissionBeforeRepository(t *testing.T) {
	t.Parallel()

	service, err := NewService(&repositoryStub{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	authorization := mustAuthorization(t, []auth.PermissionGrant{{
		Permission: "store.read",
		Scope:      auth.PermissionGrantScopePlatform,
	}})

	_, err = service.GetMerchant(
		context.Background(),
		authorization,
		"m_test_security",
	)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("GetMerchant error = %v; want ErrForbidden", err)
	}
}

func TestServiceNormalizesNotFoundAndUnavailable(t *testing.T) {
	t.Parallel()

	authorization := mustAuthorization(t, []auth.PermissionGrant{{
		Permission: "merchant.read",
		Scope:      auth.PermissionGrantScopePlatform,
	}})
	tests := []struct {
		name string
		err  error
		want error
	}{
		{
			name: "not found or unauthorized",
			err:  fmt.Errorf("hidden detail: %w", ErrNotFound),
			want: ErrNotFound,
		},
		{
			name: "dependency",
			err:  errors.New("driver details"),
			want: ErrUnavailable,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			service, serviceErr := NewService(&repositoryStub{
				getMerchant: func(
					context.Context,
					AuthorizationScope,
					string,
				) (Merchant, error) {
					return Merchant{}, test.err
				},
			})
			if serviceErr != nil {
				t.Fatalf("NewService: %v", serviceErr)
			}
			_, readErr := service.GetMerchant(
				context.Background(),
				authorization,
				"m_test_security",
			)
			if !errors.Is(readErr, test.want) {
				t.Fatalf("error = %v; want %v", readErr, test.want)
			}
			if test.want == ErrNotFound && readErr != ErrNotFound {
				t.Fatalf("not-found detail was not normalized: %v", readErr)
			}
		})
	}
}

func TestAPIKeyResultsAreCanonicalDefensiveCopies(t *testing.T) {
	t.Parallel()

	sourcePermissions := []string{"payment_intent.create"}
	sourceIPs := []string{"192.0.2.0/24", "203.0.113.0/24"}
	now := time.Date(2026, 7, 29, 1, 2, 3, 0, time.UTC)
	repository := &repositoryStub{
		getAPIKey: func(
			context.Context,
			AuthorizationScope,
			string,
			string,
			string,
		) (APIKeyMetadata, error) {
			return APIKeyMetadata{
				MerchantNo:        "m_test_security",
				StoreNo:           "s_test_security",
				KeyID:             "w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				SecretFingerprint: "0123456789abcdef",
				Permissions:       sourcePermissions,
				AllowedIPs:        sourceIPs,
				Status:            "ACTIVE",
				Version:           1,
				CreatedAt:         now,
				UpdatedAt:         now,
			}, nil
		},
	}
	service, err := NewService(repository)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	authorization := mustAuthorization(t, []auth.PermissionGrant{{
		Permission: "api_key.read",
		Scope:      auth.PermissionGrantScopePlatform,
	}})

	item, err := service.GetAPIKey(
		context.Background(),
		authorization,
		"m_test_security",
		"s_test_security",
		"w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	)
	if err != nil {
		t.Fatalf("GetAPIKey: %v", err)
	}
	if want := []string{"payment_intent.create"}; !reflect.DeepEqual(
		item.Permissions,
		want,
	) {
		t.Fatalf("Permissions = %#v; want %#v", item.Permissions, want)
	}
	if want := []string{"192.0.2.0/24", "203.0.113.0/24"}; !reflect.DeepEqual(
		item.AllowedIPs,
		want,
	) {
		t.Fatalf("AllowedIPs = %#v; want %#v", item.AllowedIPs, want)
	}
	item.Permissions[0] = "mutated"
	item.AllowedIPs[0] = "mutated"
	if sourcePermissions[0] != "payment_intent.create" ||
		sourceIPs[0] != "192.0.2.0/24" {
		t.Fatal("caller mutation changed repository-owned slices")
	}
}

func TestServiceRejectsAPIKeyVersionOutsideFrozenV20Lifecycle(
	t *testing.T,
) {
	t.Parallel()

	now := time.Date(2026, 7, 30, 1, 2, 3, 0, time.UTC)
	revokedAt := now.Add(time.Minute)
	service, err := NewService(&repositoryStub{
		getAPIKey: func(
			context.Context,
			AuthorizationScope,
			string,
			string,
			string,
		) (APIKeyMetadata, error) {
			return APIKeyMetadata{
				MerchantNo:        "m_test_security",
				StoreNo:           "s_test_security",
				KeyID:             "w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				SecretFingerprint: "0123456789abcdef",
				Permissions:       []string{"payment_intent.create"},
				AllowedIPs:        []string{},
				Status:            "REVOKED",
				Version:           3,
				RevokedAt:         &revokedAt,
				CreatedAt:         now,
				UpdatedAt:         revokedAt,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	authorization := mustAuthorization(t, []auth.PermissionGrant{{
		Permission: "api_key.read",
		Scope:      auth.PermissionGrantScopePlatform,
	}})
	_, err = service.GetAPIKey(
		context.Background(),
		authorization,
		"m_test_security",
		"s_test_security",
		"w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("version=3 read error = %v; want ErrUnavailable", err)
	}
}

func TestConstructorsAndPublicMethodsRejectTypedNil(t *testing.T) {
	t.Parallel()

	var typedNilRepository *repositoryStub
	if _, err := NewService(typedNilRepository); !errors.Is(
		err,
		ErrInvalidServiceConfig,
	) {
		t.Fatalf("NewService typed-nil error = %v", err)
	}

	var service *Service
	if _, err := service.ListMerchants(
		context.Background(),
		nil,
		ListOptions{},
	); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil service error = %v; want ErrUnavailable", err)
	}
}

func TestPublicReferenceValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		value     string
		validator func(string) bool
		want      bool
	}{
		{"merchant compatibility", "m_test_security", validateMerchantNo, true},
		{"store compatibility", "s_test_security", validateStoreNo, true},
		{"key compatibility", "w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", validateKeyID, true},
		{"uppercase ULID suffix", "m_01KABCDE0123456789XYZ", validateMerchantNo, true},
		{"wrong prefix", "s_test_security", validateMerchantNo, false},
		{"SQL syntax", "m_test' OR TRUE--", validateMerchantNo, false},
		{"space", "m_test security", validateMerchantNo, false},
		{"legacy format", "key_live__xxx", validateKeyID, false},
		{"trailing separator", "s_test_", validateStoreNo, false},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := test.validator(test.value); got != test.want {
				t.Fatalf("validation(%q) = %t; want %t", test.value, got, test.want)
			}
		})
	}
}

func TestListOptionsAreStrict(t *testing.T) {
	t.Parallel()

	for _, options := range []ListOptions{
		{Limit: -1},
		{Limit: MaxListLimit + 1},
		{After: "invalid"},
	} {
		if _, err := normalizeListOptions(
			options,
			validateMerchantNo,
		); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("options %#v error = %v; want ErrInvalidRequest", options, err)
		}
	}
}

func mustAuthorization(
	t *testing.T,
	grants []auth.PermissionGrant,
) *auth.Authorization {
	t.Helper()
	authorization, err := auth.NewAuthorization(
		[]string{
			"merchant.read",
			"store.read",
			"api_key.read",
		},
		grants,
	)
	if err != nil {
		t.Fatalf("NewAuthorization: %v", err)
	}
	return authorization
}
