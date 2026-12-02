package tenant

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

type postgresRowFunc func(dest ...any) error

func (row postgresRowFunc) Scan(dest ...any) error {
	return row(dest...)
}

type postgresQueryerStub struct {
	queryRow func(context.Context, string, ...any) postgresRow
	query    func(context.Context, string, ...any) (postgresRows, error)
}

func (stub *postgresQueryerStub) QueryRow(
	ctx context.Context,
	sql string,
	args ...any,
) postgresRow {
	if stub.queryRow == nil {
		panic("unexpected QueryRow")
	}
	return stub.queryRow(ctx, sql, args...)
}

func (stub *postgresQueryerStub) Query(
	ctx context.Context,
	sql string,
	args ...any,
) (postgresRows, error) {
	if stub.query == nil {
		panic("unexpected Query")
	}
	return stub.query(ctx, sql, args...)
}

func TestTenantSQLAlwaysAppliesScopeAndNeverSelectsSecretMaterial(t *testing.T) {
	t.Parallel()

	queries := map[string]string{
		"list merchants": listMerchantsSQL,
		"get merchant":   getMerchantSQL,
		"list stores":    listStoresSQL,
		"get store":      getStoreSQL,
		"list API keys":  listAPIKeysSQL,
		"get API key":    getAPIKeySQL,
	}
	for name, query := range queries {
		name, query := name, query
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			normalized := strings.Join(strings.Fields(query), " ")
			if !strings.Contains(
				normalized,
				"($1::boolean OR m.id = ANY(($2::text[])::uuid[]))",
			) {
				t.Fatalf("query lacks SQL authorization predicate:\n%s", query)
			}
			for _, forbiddenColumn := range []string{
				"SELECT *",
				"secret_ciphertext",
				"secret_nonce",
				"secret_hash",
				"secret_key_version",
				"checkout_settings",
			} {
				if strings.Contains(query, forbiddenColumn) {
					t.Fatalf(
						"query exposes forbidden column %q:\n%s",
						forbiddenColumn,
						query,
					)
				}
			}
		})
	}
}

func TestPostgresConstructorAndMethodsRejectTypedNil(t *testing.T) {
	t.Parallel()

	var typedNilQueryer *postgresQueryerStub
	if _, err := newPostgresRepository(typedNilQueryer); !errors.Is(
		err,
		ErrInvalidServiceConfig,
	) {
		t.Fatalf("newPostgresRepository typed-nil error = %v", err)
	}

	var repository *PostgresRepository
	if _, err := repository.GetMerchant(
		context.Background(),
		AuthorizationScope{PlatformAllowed: true, trusted: true},
		"m_test_security",
	); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil repository error = %v; want ErrUnavailable", err)
	}
}

func TestPostgresGetMerchantPassesScopeAsFirstArguments(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 29, 1, 2, 3, 0, time.UTC)
	var observedArgs []any
	queryer := &postgresQueryerStub{
		queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) postgresRow {
			if sql != getMerchantSQL {
				t.Fatalf("SQL constant changed")
			}
			observedArgs = append([]any(nil), args...)
			return postgresRowFunc(func(dest ...any) error {
				values := []any{
					"m_test_security",
					"Test Merchant",
					"ACTIVE",
					int64(1),
					"UTC",
					"USDT",
					"CRYPTO",
					25,
					now,
					now,
				}
				if len(dest) != len(values) {
					return errors.New("unexpected scan arity")
				}
				for index, value := range values {
					switch target := dest[index].(type) {
					case *string:
						*target = value.(string)
					case *int:
						*target = value.(int)
					case *int64:
						*target = value.(int64)
					case *time.Time:
						*target = value.(time.Time)
					default:
						return errors.New("unexpected scan type")
					}
				}
				return nil
			})
		},
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatalf("newPostgresRepository: %v", err)
	}
	scope := AuthorizationScope{
		PlatformAllowed: false,
		MerchantIDs:     []string{testMerchantA},
		trusted:         true,
	}

	item, err := repository.GetMerchant(
		context.Background(),
		scope,
		"m_test_security",
	)
	if err != nil {
		t.Fatalf("GetMerchant: %v", err)
	}
	if item.DefaultPricingCurrency != (Currency{Code: "USDT", Kind: "CRYPTO"}) {
		t.Fatalf(
			"currency = %#v; want USDT/CRYPTO",
			item.DefaultPricingCurrency,
		)
	}
	if len(observedArgs) != 3 {
		t.Fatalf("args = %#v; want 3", observedArgs)
	}
	if observedArgs[0] != false {
		t.Fatalf("platform arg = %#v; want false", observedArgs[0])
	}
	if !reflect.DeepEqual(observedArgs[1], []string{testMerchantA}) {
		t.Fatalf("merchant scope arg = %#v", observedArgs[1])
	}
	if observedArgs[2] != "m_test_security" {
		t.Fatalf("public ref arg = %#v", observedArgs[2])
	}

	scope.MerchantIDs[0] = testMerchantB
	if !reflect.DeepEqual(observedArgs[1], []string{testMerchantA}) {
		t.Fatal("query argument aliases caller-owned MerchantIDs")
	}
}

func TestRepositoryScopeValidationIsFailClosed(t *testing.T) {
	t.Parallel()

	repository, err := newPostgresRepository(&postgresQueryerStub{})
	if err != nil {
		t.Fatalf("newPostgresRepository: %v", err)
	}
	_, err = repository.GetMerchant(
		context.Background(),
		AuthorizationScope{},
		"m_test_security",
	)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("empty scope error = %v; want ErrForbidden", err)
	}
	_, err = repository.GetMerchant(
		context.Background(),
		AuthorizationScope{PlatformAllowed: true},
		"m_test_security",
	)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("forged scope error = %v; want ErrForbidden", err)
	}
	_, err = repository.GetMerchant(
		context.Background(),
		AuthorizationScope{
			MerchantIDs: []string{"not-a-uuid"},
			trusted:     true,
		},
		"m_test_security",
	)
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid UUID error = %v; want ErrInvalidRequest", err)
	}
}

func TestPublicModelsDoNotContainInternalOrSecretFields(t *testing.T) {
	t.Parallel()

	for _, model := range []any{Merchant{}, Store{}, APIKeyMetadata{}} {
		modelType := reflect.TypeOf(model)
		for index := range modelType.NumField() {
			field := modelType.Field(index)
			name := strings.ToLower(field.Name + " " + field.Tag.Get("json"))
			for _, forbidden := range []string{
				"uuid",
				"ciphertext",
				"nonce",
				"secret_hash",
				"secret_key_version",
				"checkout_settings",
			} {
				if strings.Contains(name, forbidden) {
					t.Fatalf(
						"%s contains forbidden field %s",
						modelType.Name(),
						field.Name,
					)
				}
			}
		}
	}
}
