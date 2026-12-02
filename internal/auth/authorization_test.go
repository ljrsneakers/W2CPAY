package auth

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const (
	authorizationMerchantA = "019fa811-1234-7123-8123-1234567890ab"
	authorizationMerchantB = "019fa812-1234-7123-8123-1234567890ab"
)

var authorizationPermissionCatalog = []string{
	"merchant.read",
	"invoice.read",
	"invoice.manual_confirm",
	"setting.write",
}

func TestAuthorizationScopeEvaluation(t *testing.T) {
	authorization, err := NewAuthorization(
		authorizationPermissionCatalog,
		[]PermissionGrant{
			{
				Permission: "invoice.read",
				Scope:      PermissionGrantScopePlatform,
			},
			{
				Permission: "merchant.read",
				Scope:      PermissionGrantScopeMerchant,
				MerchantID: authorizationMerchantA,
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		permission string
		merchantID *string
		want       bool
	}{
		{name: "platform grant on platform resource", permission: "invoice.read", want: true},
		{name: "platform grant on merchant A", permission: "invoice.read", merchantID: pointerToString(authorizationMerchantA), want: true},
		{name: "platform grant on merchant B", permission: "invoice.read", merchantID: pointerToString(authorizationMerchantB), want: true},
		{name: "merchant grant on exact merchant", permission: "merchant.read", merchantID: pointerToString(authorizationMerchantA), want: true},
		{name: "merchant grant denied on platform", permission: "merchant.read", want: false},
		{name: "merchant grant denied across merchants", permission: "merchant.read", merchantID: pointerToString(authorizationMerchantB), want: false},
		{name: "known but ungranted", permission: "setting.write", merchantID: pointerToString(authorizationMerchantA), want: false},
		{name: "unknown permission", permission: "wallet.read", merchantID: pointerToString(authorizationMerchantA), want: false},
		{name: "empty permission", permission: "", merchantID: pointerToString(authorizationMerchantA), want: false},
		{name: "role string is not authority", permission: "SUPER_ADMIN", merchantID: pointerToString(authorizationMerchantA), want: false},
		{name: "empty merchant scope", permission: "invoice.read", merchantID: pointerToString(""), want: false},
		{name: "malformed merchant scope", permission: "invoice.read", merchantID: pointerToString("merchant-a"), want: false},
		{name: "uppercase merchant scope", permission: "invoice.read", merchantID: pointerToString(strings.ToUpper(authorizationMerchantA)), want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := authorization.Allows(test.permission, test.merchantID); got != test.want {
				t.Fatalf("Allows(%q, %v) = %v; want %v", test.permission, test.merchantID, got, test.want)
			}
		})
	}
}

func TestAuthorizationRejectsInvalidCatalogAndGrants(t *testing.T) {
	tests := []struct {
		name    string
		catalog []string
		grants  []PermissionGrant
		want    error
	}{
		{
			name:    "invalid catalog permission",
			catalog: []string{"merchant.read", "SUPER_ADMIN"},
			want:    ErrInvalidPermissionCode,
		},
		{
			name:    "invalid grant permission",
			catalog: []string{"merchant.read"},
			grants: []PermissionGrant{{
				Permission: "merchant.*",
				Scope:      PermissionGrantScopePlatform,
			}},
			want: ErrInvalidPermissionCode,
		},
		{
			name:    "unknown grant permission",
			catalog: []string{"merchant.read"},
			grants: []PermissionGrant{{
				Permission: "merchant.write",
				Scope:      PermissionGrantScopePlatform,
			}},
			want: ErrUnknownPermission,
		},
		{
			name:    "empty scope",
			catalog: []string{"merchant.read"},
			grants: []PermissionGrant{{
				Permission: "merchant.read",
			}},
			want: ErrInvalidPermissionGrantScope,
		},
		{
			name:    "unknown scope",
			catalog: []string{"merchant.read"},
			grants: []PermissionGrant{{
				Permission: "merchant.read",
				Scope:      PermissionGrantScope("STORE"),
			}},
			want: ErrInvalidPermissionGrantScope,
		},
		{
			name:    "platform grant with merchant",
			catalog: []string{"merchant.read"},
			grants: []PermissionGrant{{
				Permission: "merchant.read",
				Scope:      PermissionGrantScopePlatform,
				MerchantID: authorizationMerchantA,
			}},
			want: ErrInvalidPermissionGrant,
		},
		{
			name:    "merchant grant without merchant",
			catalog: []string{"merchant.read"},
			grants: []PermissionGrant{{
				Permission: "merchant.read",
				Scope:      PermissionGrantScopeMerchant,
			}},
			want: ErrInvalidPermissionGrant,
		},
		{
			name:    "merchant grant with malformed UUID",
			catalog: []string{"merchant.read"},
			grants: []PermissionGrant{{
				Permission: "merchant.read",
				Scope:      PermissionGrantScopeMerchant,
				MerchantID: "not-a-uuid",
			}},
			want: ErrInvalidPermissionGrant,
		},
		{
			name:    "merchant grant with uppercase UUID",
			catalog: []string{"merchant.read"},
			grants: []PermissionGrant{{
				Permission: "merchant.read",
				Scope:      PermissionGrantScopeMerchant,
				MerchantID: strings.ToUpper(authorizationMerchantA),
			}},
			want: ErrInvalidPermissionGrant,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewAuthorization(test.catalog, test.grants); !errors.Is(err, test.want) {
				t.Fatalf("NewAuthorization() error = %v; want %v", err, test.want)
			}
		})
	}
}

func TestPermissionCodePolicy(t *testing.T) {
	valid := []string{
		"a.b",
		"merchant.read",
		"invoice.manual_confirm",
		"api_key.create2",
	}
	for _, permission := range valid {
		t.Run("valid_"+permission, func(t *testing.T) {
			if !isValidPermissionCode(permission) {
				t.Fatalf("%q should be valid", permission)
			}
		})
	}

	invalid := []string{
		"",
		"a",
		".read",
		"merchant.",
		"merchant",
		"merchant..read",
		"Merchant.read",
		"merchant.READ",
		"merchant-read",
		"merchant._read",
		"merchant.read_",
		"merchant.read__all",
		"merchant.*",
		"merchant.read.extra",
		"商户.read",
		strings.Repeat("a", maxPermissionComponentLength+1) + ".read",
		"merchant." + strings.Repeat("a", maxPermissionComponentLength+1),
	}
	for _, permission := range invalid {
		t.Run("invalid_"+permission, func(t *testing.T) {
			if isValidPermissionCode(permission) {
				t.Fatalf("%q should be invalid", permission)
			}
		})
	}
}

func TestAuthorizationDeduplicatesAndSortsEffectivePermissions(t *testing.T) {
	input := []PermissionGrant{
		{Permission: "merchant.read", Scope: PermissionGrantScopeMerchant, MerchantID: authorizationMerchantB},
		{Permission: "invoice.read", Scope: PermissionGrantScopeMerchant, MerchantID: authorizationMerchantA},
		{Permission: "merchant.read", Scope: PermissionGrantScopePlatform},
		{Permission: "invoice.read", Scope: PermissionGrantScopePlatform},
		{Permission: "merchant.read", Scope: PermissionGrantScopeMerchant, MerchantID: authorizationMerchantA},
		{Permission: "invoice.read", Scope: PermissionGrantScopeMerchant, MerchantID: authorizationMerchantA},
		{Permission: "merchant.read", Scope: PermissionGrantScopePlatform},
	}
	authorization, err := NewAuthorization(authorizationPermissionCatalog, input)
	if err != nil {
		t.Fatal(err)
	}
	want := []PermissionGrant{
		{Permission: "invoice.read", Scope: PermissionGrantScopePlatform},
		{Permission: "invoice.read", Scope: PermissionGrantScopeMerchant, MerchantID: authorizationMerchantA},
		{Permission: "merchant.read", Scope: PermissionGrantScopePlatform},
		{Permission: "merchant.read", Scope: PermissionGrantScopeMerchant, MerchantID: authorizationMerchantA},
		{Permission: "merchant.read", Scope: PermissionGrantScopeMerchant, MerchantID: authorizationMerchantB},
	}
	first := authorization.EffectivePermissions()
	if !reflect.DeepEqual(first, want) {
		t.Fatalf("EffectivePermissions() = %#v; want %#v", first, want)
	}

	first[0] = PermissionGrant{Permission: "setting.write", Scope: PermissionGrantScopePlatform}
	second := authorization.EffectivePermissions()
	if !reflect.DeepEqual(second, want) {
		t.Fatalf("caller mutated authorization snapshot: %#v", second)
	}

	reversed := make([]PermissionGrant, len(input))
	for index := range input {
		reversed[len(input)-1-index] = input[index]
	}
	other, err := NewAuthorization(authorizationPermissionCatalog, reversed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(other.EffectivePermissions(), want) {
		t.Fatalf("effective order depends on input order: %#v", other.EffectivePermissions())
	}
}

func TestAuthorizationZeroValueDenies(t *testing.T) {
	var zero Authorization
	if zero.Allows("merchant.read", pointerToString(authorizationMerchantA)) {
		t.Fatal("zero Authorization allowed a merchant request")
	}
	if zero.Allows("merchant.read", nil) {
		t.Fatal("zero Authorization allowed a platform request")
	}
	if got := zero.EffectivePermissions(); len(got) != 0 {
		t.Fatalf("zero EffectivePermissions() = %#v", got)
	}

	var nilAuthorization *Authorization
	if nilAuthorization.Allows("merchant.read", pointerToString(authorizationMerchantA)) {
		t.Fatal("nil Authorization allowed a request")
	}
	if got := nilAuthorization.EffectivePermissions(); len(got) != 0 {
		t.Fatalf("nil EffectivePermissions() = %#v", got)
	}
}

func TestAuthorizationConcurrentReadOnlyUse(t *testing.T) {
	authorization, err := NewAuthorization(
		authorizationPermissionCatalog,
		[]PermissionGrant{
			{Permission: "invoice.read", Scope: PermissionGrantScopePlatform},
			{
				Permission: "merchant.read",
				Scope:      PermissionGrantScopeMerchant,
				MerchantID: authorizationMerchantA,
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	const workerCount = 32
	const iterationCount = 500
	start := make(chan struct{})
	failures := make(chan string, workerCount)
	var workers sync.WaitGroup
	for worker := 0; worker < workerCount; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			for iteration := 0; iteration < iterationCount; iteration++ {
				if !authorization.Allows("invoice.read", pointerToString(authorizationMerchantB)) {
					failures <- "platform permission was denied"
					return
				}
				if authorization.Allows("merchant.read", pointerToString(authorizationMerchantB)) {
					failures <- "cross-merchant permission was allowed"
					return
				}
				if len(authorization.EffectivePermissions()) != 2 {
					failures <- "effective permission count changed"
					return
				}
			}
		}()
	}
	close(start)
	workers.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
}

func pointerToString(value string) *string {
	return &value
}
