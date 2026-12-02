package auth

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type adminAuthorizationRowFunc func(dest ...any) error

func (row adminAuthorizationRowFunc) Scan(dest ...any) error {
	return row(dest...)
}

type adminAuthorizationQueryerStub struct {
	row       pgx.Row
	ctx       context.Context
	sql       string
	args      []any
	callCount int
}

func (queryer *adminAuthorizationQueryerStub) QueryRow(
	ctx context.Context,
	sql string,
	args ...any,
) pgx.Row {
	queryer.callCount++
	queryer.ctx = ctx
	queryer.sql = sql
	queryer.args = append([]any(nil), args...)
	return queryer.row
}

func validAdminAuthorizationRow(
	permissionJSON string,
	grantJSON string,
) pgx.Row {
	return validAdminAuthorizationRowWithRoles(
		permissionJSON,
		`[]`,
		grantJSON,
	)
}

func validAdminAuthorizationRowWithRoles(
	permissionJSON string,
	roleJSON string,
	grantJSON string,
) pgx.Row {
	return adminAuthorizationRowFunc(func(dest ...any) error {
		*dest[0].(*string) = testAdminUserID
		*dest[1].(*string) = "admin"
		*dest[2].(*string) = "admin@example.com"
		*dest[3].(*[]byte) = []byte(permissionJSON)
		*dest[4].(*[]byte) = []byte(roleJSON)
		*dest[5].(*[]byte) = []byte(grantJSON)
		return nil
	})
}

func TestPostgresAdminAuthorizationResolverResolvesLiveDatabaseGrants(t *testing.T) {
	queryer := &adminAuthorizationQueryerStub{
		row: validAdminAuthorizationRowWithRoles(
			`["invoice.read","merchant.read","setting.write"]`,
			`[
				{"code":"SUPER_ADMIN","scope":"PLATFORM","merchant_id":""},
				{"code":"MERCHANT_VIEWER","scope":"MERCHANT","merchant_id":"019fa812-1234-7123-8123-1234567890ab"},
				{"code":"MERCHANT_VIEWER","scope":"MERCHANT","merchant_id":"019fa811-1234-7123-8123-1234567890ab"}
			]`,
			`[
				{"permission":"merchant.read","scope":"MERCHANT","merchant_id":"019fa812-1234-7123-8123-1234567890ab"},
				{"permission":"invoice.read","scope":"PLATFORM","merchant_id":""},
				{"permission":"merchant.read","scope":"MERCHANT","merchant_id":"019fa812-1234-7123-8123-1234567890ab"}
			]`,
		),
	}
	resolver, err := newPostgresAdminAuthorizationResolver(queryer)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	type contextKey string
	const requestKey contextKey = "request"
	ctx := context.WithValue(context.Background(), requestKey, "req-1")
	principal, err := resolver.Resolve(ctx, testAdminUserID)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if principal.UserID != testAdminUserID ||
		principal.Username != "admin" ||
		principal.Email != "admin@example.com" ||
		principal.Authorization == nil {
		t.Fatalf("unexpected principal: %#v", principal)
	}
	wantRoles := []AdminRoleAssignment{
		{
			Code:       "MERCHANT_VIEWER",
			Scope:      PermissionGrantScopeMerchant,
			MerchantID: authorizationMerchantA,
		},
		{
			Code:       "MERCHANT_VIEWER",
			Scope:      PermissionGrantScopeMerchant,
			MerchantID: authorizationMerchantB,
		},
		{
			Code:  "SUPER_ADMIN",
			Scope: PermissionGrantScopePlatform,
		},
	}
	if !reflect.DeepEqual(principal.Roles, wantRoles) {
		t.Fatalf("Roles = %#v; want %#v", principal.Roles, wantRoles)
	}
	if queryer.ctx != ctx ||
		queryer.callCount != 1 ||
		len(queryer.args) != 4 ||
		queryer.args[0] != testAdminUserID ||
		queryer.args[1] != maxAdminPermissionCatalogItems+1 ||
		queryer.args[2] != maxAdminRoleAssignments+1 ||
		queryer.args[3] != maxAdminPermissionGrants+1 {
		t.Fatalf(
			"query did not preserve request context/input: ctx=%v calls=%d args=%#v",
			queryer.ctx,
			queryer.callCount,
			queryer.args,
		)
	}
	if !principal.Authorization.Allows("invoice.read", nil) {
		t.Fatal("live platform grant was denied")
	}
	if !principal.Authorization.Allows(
		"merchant.read",
		pointerToString(authorizationMerchantB),
	) {
		t.Fatal("live merchant grant was denied")
	}
	if principal.Authorization.Allows(
		"merchant.read",
		pointerToString(authorizationMerchantA),
	) {
		t.Fatal("merchant grant crossed tenant boundary")
	}
	if principal.Authorization.Allows("setting.write", nil) {
		t.Fatal("known but ungranted permission was allowed")
	}
	want := []PermissionGrant{
		{
			Permission: "invoice.read",
			Scope:      PermissionGrantScopePlatform,
		},
		{
			Permission: "merchant.read",
			Scope:      PermissionGrantScopeMerchant,
			MerchantID: authorizationMerchantB,
		},
	}
	if got := principal.Authorization.EffectivePermissions(); !reflect.DeepEqual(got, want) {
		t.Fatalf("EffectivePermissions() = %#v; want %#v", got, want)
	}
}

func TestPostgresAdminAuthorizationResolverActiveUserWithoutBindingsDeniesAll(
	t *testing.T,
) {
	queryer := &adminAuthorizationQueryerStub{
		row: validAdminAuthorizationRow(
			`["invoice.read","merchant.read"]`,
			`[]`,
		),
	}
	resolver, err := newPostgresAdminAuthorizationResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}

	principal, err := resolver.Resolve(context.Background(), testAdminUserID)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if principal.Authorization == nil {
		t.Fatal("active principal did not receive a deny-all snapshot")
	}
	if principal.Authorization.Allows("invoice.read", nil) ||
		principal.Authorization.Allows(
			"merchant.read",
			pointerToString(authorizationMerchantA),
		) ||
		len(principal.Authorization.EffectivePermissions()) != 0 {
		t.Fatalf(
			"principal without live bindings received authority: %#v",
			principal.Authorization.EffectivePermissions(),
		)
	}
}

func TestPostgresAdminAuthorizationResolverRejectsInactiveOrDeletedPrincipal(
	t *testing.T,
) {
	queryer := &adminAuthorizationQueryerStub{
		row: adminAuthorizationRowFunc(func(...any) error {
			return pgx.ErrNoRows
		}),
	}
	resolver, err := newPostgresAdminAuthorizationResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := resolver.Resolve(
		context.Background(),
		testAdminUserID,
	); !errors.Is(err, ErrAdminAuthorizationPrincipalNotActive) {
		t.Fatalf("error = %v; want inactive principal", err)
	}
}

func TestValidResolvedAdminIdentityUsesDatabaseCharacterLengths(t *testing.T) {
	if !validResolvedAdminIdentity(
		strings.Repeat("管", 64),
		"管理员@example.com",
	) {
		t.Fatal("valid multibyte database identity was rejected by byte length")
	}
	if validResolvedAdminIdentity(
		strings.Repeat("管", 65),
		"管理员@example.com",
	) {
		t.Fatal("identity longer than the database character limit was accepted")
	}
}

func TestPostgresAdminAuthorizationResolverQueryIsFailClosed(t *testing.T) {
	requiredFragments := []string{
		"u.status = 'ACTIVE'",
		"u.two_factor_enabled",
		"u.locked_until <= statement_timestamp()",
		"urb.scope = '{}'::jsonb",
		"r.scope_type = 'PLATFORM'",
		"urb.merchant_id IS NULL",
		"r.scope_type = 'MERCHANT'",
		"urb.merchant_id IS NOT NULL",
		"m.status = 'ACTIVE'",
		"SELECT DISTINCT",
		"LIMIT $2",
		"LIMIT $3",
		"LIMIT $4",
	}
	for _, fragment := range requiredFragments {
		if !strings.Contains(resolveAdminAuthorizationSQL, fragment) {
			t.Errorf("resolver SQL lacks fail-closed predicate %q", fragment)
		}
	}
	if strings.Contains(strings.ToLower(resolveAdminAuthorizationSQL), "jwt") {
		t.Fatal("resolver SQL unexpectedly consumes token authority")
	}
	if strings.Contains(strings.ToLower(resolveAdminAuthorizationSQL), "u.role") ||
		strings.Contains(strings.ToLower(resolveAdminAuthorizationSQL), "users.role") {
		t.Fatal("resolver SQL unexpectedly consumes the legacy users.role field")
	}
	for _, fragment := range []string{
		"r.code",
		"FROM auth.user_role_bindings",
		"JOIN auth.roles",
		"ORDER BY",
	} {
		if !strings.Contains(resolveAdminAuthorizationSQL, fragment) {
			t.Errorf("resolver SQL lacks live role snapshot fragment %q", fragment)
		}
	}
}

func TestPostgresAdminAuthorizationResolverRejectsInvalidProtocolResults(
	t *testing.T,
) {
	tests := []struct {
		name string
		row  pgx.Row
	}{
		{
			name: "identity mismatch",
			row: adminAuthorizationRowFunc(func(dest ...any) error {
				*dest[0].(*string) = testAdminSessionID
				*dest[1].(*string) = "admin"
				*dest[2].(*string) = "admin@example.com"
				*dest[3].(*[]byte) = []byte(`[]`)
				*dest[4].(*[]byte) = []byte(`[]`)
				*dest[5].(*[]byte) = []byte(`[]`)
				return nil
			}),
		},
		{
			name: "malformed catalog",
			row: validAdminAuthorizationRow(
				`{"invoice.read":true}`,
				`[]`,
			),
		},
		{
			name: "unknown grant permission",
			row: validAdminAuthorizationRow(
				`["invoice.read"]`,
				`[{"permission":"setting.write","scope":"PLATFORM","merchant_id":""}]`,
			),
		},
		{
			name: "unknown grant field",
			row: validAdminAuthorizationRow(
				`["invoice.read"]`,
				`[{"permission":"invoice.read","scope":"PLATFORM","merchant_id":"","role":"SUPER_ADMIN"}]`,
			),
		},
		{
			name: "grant lacks merchant scope",
			row: validAdminAuthorizationRow(
				`["invoice.read"]`,
				`[{"permission":"invoice.read","scope":"MERCHANT","merchant_id":""}]`,
			),
		},
		{
			name: "malformed role assignments",
			row: validAdminAuthorizationRowWithRoles(
				`["invoice.read"]`,
				`{"role":"SUPER_ADMIN"}`,
				`[]`,
			),
		},
		{
			name: "unknown role field",
			row: validAdminAuthorizationRowWithRoles(
				`["invoice.read"]`,
				`[{"code":"SUPER_ADMIN","scope":"PLATFORM","merchant_id":"","token_role":true}]`,
				`[]`,
			),
		},
		{
			name: "invalid role code",
			row: validAdminAuthorizationRowWithRoles(
				`["invoice.read"]`,
				`[{"code":"super_admin","scope":"PLATFORM","merchant_id":""}]`,
				`[]`,
			),
		},
		{
			name: "platform role with merchant",
			row: validAdminAuthorizationRowWithRoles(
				`["invoice.read"]`,
				`[{"code":"SUPER_ADMIN","scope":"PLATFORM","merchant_id":"019fa812-1234-7123-8123-1234567890ab"}]`,
				`[]`,
			),
		},
		{
			name: "merchant role without merchant",
			row: validAdminAuthorizationRowWithRoles(
				`["invoice.read"]`,
				`[{"code":"MERCHANT_VIEWER","scope":"MERCHANT","merchant_id":""}]`,
				`[]`,
			),
		},
		{
			name: "duplicate role assignment",
			row: validAdminAuthorizationRowWithRoles(
				`["invoice.read"]`,
				`[
					{"code":"SUPER_ADMIN","scope":"PLATFORM","merchant_id":""},
					{"code":"SUPER_ADMIN","scope":"PLATFORM","merchant_id":""}
				]`,
				`[]`,
			),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolver, err := newPostgresAdminAuthorizationResolver(
				&adminAuthorizationQueryerStub{row: test.row},
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := resolver.Resolve(
				context.Background(),
				testAdminUserID,
			); !errors.Is(err, ErrAdminAuthorizationUnavailable) {
				t.Fatalf("error = %v; want unavailable", err)
			}
		})
	}
}

func TestPostgresAdminAuthorizationResolverPropagatesCallerCancellation(
	t *testing.T,
) {
	queryer := &adminAuthorizationQueryerStub{
		row: adminAuthorizationRowFunc(func(...any) error {
			return context.DeadlineExceeded
		}),
	}
	resolver, err := newPostgresAdminAuthorizationResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := resolver.Resolve(ctx, testAdminUserID); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v; want context cancellation", err)
	}
	if queryer.callCount != 0 {
		t.Fatal("resolver queried after caller context cancellation")
	}
}

func TestPostgresAdminAuthorizationResolverRejectsInvalidInputBeforeQuery(
	t *testing.T,
) {
	queryer := &adminAuthorizationQueryerStub{
		row: validAdminAuthorizationRow(`[]`, `[]`),
	}
	resolver, err := newPostgresAdminAuthorizationResolver(queryer)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := resolver.Resolve(
		context.Background(),
		"not-a-user-id",
	); !errors.Is(err, ErrInvalidAdminAuthorizationRequest) {
		t.Fatalf("error = %v; want invalid request", err)
	}
	if queryer.callCount != 0 {
		t.Fatal("resolver queried with invalid user ID")
	}
	if _, err := resolver.Resolve(
		nil,
		testAdminUserID,
	); !errors.Is(err, ErrInvalidAdminAuthorizationRequest) {
		t.Fatalf("nil-context error = %v; want invalid request", err)
	}
	if queryer.callCount != 0 {
		t.Fatal("resolver queried with nil context")
	}
}

func TestPostgresAdminAuthorizationResolverExecutesRealRoleSnapshotQuery(
	t *testing.T,
) {
	databaseURL := os.Getenv("W2CPAY_TEST_DATABASE_API_URL")
	if databaseURL == "" {
		t.Skip("PostgreSQL API integration URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open auth pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping auth database: %v", err)
	}
	resolver, err := NewPostgresAdminAuthorizationResolver(pool)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	_, err = resolver.Resolve(
		ctx,
		"019fa8ff-1234-7123-8123-1234567890ab",
	)
	if !errors.Is(err, ErrAdminAuthorizationPrincipalNotActive) {
		t.Fatalf(
			"real role snapshot query error=%v; want inactive principal",
			err,
		)
	}
}

func TestNewPostgresAdminAuthorizationResolverRejectsNilDependencies(
	t *testing.T,
) {
	if _, err := NewPostgresAdminAuthorizationResolver(nil); !errors.Is(
		err,
		ErrInvalidAdminAuthorizationResolverConfig,
	) {
		t.Fatalf("public constructor error = %v", err)
	}
	if _, err := newPostgresAdminAuthorizationResolver(nil); !errors.Is(
		err,
		ErrInvalidAdminAuthorizationResolverConfig,
	) {
		t.Fatalf("internal constructor error = %v", err)
	}
}
