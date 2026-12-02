package merchantauth

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type postgresRowFunc func(...any) error

func (row postgresRowFunc) Scan(dest ...any) error {
	return row(dest...)
}

type postgresQueryerStub struct {
	query func(context.Context, string, ...any) pgx.Row
}

func (stub *postgresQueryerStub) QueryRow(
	ctx context.Context,
	query string,
	args ...any,
) pgx.Row {
	return stub.query(ctx, query, args...)
}

func TestPostgresRepositoryUsesNarrowCredentialLookup(t *testing.T) {
	queryer := &postgresQueryerStub{
		query: func(
			_ context.Context,
			query string,
			args ...any,
		) pgx.Row {
			normalized := strings.Join(strings.Fields(query), " ")
			for _, fragment := range []string{
				"merchant.load_api_hmac_credential(",
				"result.result_found",
				"result.result_eligible",
				"result.result_api_key_id::text",
				"result.result_secret_envelope_version",
				"result.result_secret_ciphertext",
				"result.result_secret_nonce",
			} {
				if !strings.Contains(normalized, fragment) {
					t.Fatalf("lookup SQL missing %q: %s", fragment, query)
				}
			}
			if strings.Contains(normalized, "FROM merchant.api_keys") ||
				len(args) != 3 ||
				args[0] != testKeyID ||
				args[1] != testClientIP.String() ||
				args[2] != testTimestamp {
				t.Fatalf("unsafe lookup SQL=%s args=%#v", query, args)
			}
			return postgresRowFunc(assignEligibleCredentialRow)
		},
	}
	repository, err := NewPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := repository.LookupCredential(
		context.Background(),
		LookupCommand{
			KeyID:            testKeyID,
			ClientIP:         testClientIP,
			RequestTimestamp: testTimestamp,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !candidate.Found ||
		!candidate.Eligible ||
		candidate.APIKeyID != testAPIKeyID ||
		candidate.MerchantID != testMerchantID ||
		candidate.StoreID != testStoreID ||
		candidate.APIKeyVersion != 1 ||
		candidate.MerchantVersion != 2 ||
		candidate.StoreVersion != 3 ||
		candidate.KeyID != testKeyID ||
		len(candidate.Permissions) != 1 ||
		candidate.Permissions[0] != testPermission ||
		candidate.Envelope.EnvelopeVersion != 1 ||
		candidate.Envelope.KeyVersion != 4 ||
		!bytes.Equal(candidate.Envelope.Ciphertext, []byte{1, 2, 3}) ||
		!bytes.Equal(
			candidate.Envelope.Nonce,
			[]byte("123456789012"),
		) {
		t.Fatalf("candidate=%#v", candidate)
	}
}

func TestPostgresRepositoryRequiresNullMaterialForIneligibleRows(
	t *testing.T,
) {
	tests := []struct {
		name    string
		assign  postgresRowFunc
		wantErr bool
	}{
		{
			name: "unknown",
			assign: func(dest ...any) error {
				*dest[0].(*bool) = false
				*dest[1].(*bool) = false
				return nil
			},
		},
		{
			name: "known ineligible",
			assign: func(dest ...any) error {
				*dest[0].(*bool) = true
				*dest[1].(*bool) = false
				return nil
			},
		},
		{
			name: "ineligible leaks identifier",
			assign: func(dest ...any) error {
				*dest[0].(*bool) = true
				*dest[1].(*bool) = false
				*dest[2].(*sql.NullString) = sql.NullString{
					String: testAPIKeyID,
					Valid:  true,
				}
				return nil
			},
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository, err := NewPostgresRepository(
				&postgresQueryerStub{
					query: func(
						context.Context,
						string,
						...any,
					) pgx.Row {
						return test.assign
					},
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := repository.LookupCredential(
				context.Background(),
				LookupCommand{
					KeyID:            testKeyID,
					ClientIP:         testClientIP,
					RequestTimestamp: testTimestamp,
				},
			)
			if test.wantErr {
				if !errors.Is(err, ErrInvalidRepositoryResult) {
					t.Fatalf("candidate=%#v error=%v", candidate, err)
				}
				return
			}
			if err != nil ||
				candidate.Found != (test.name == "known ineligible") ||
				candidate.Eligible {
				t.Fatalf("candidate=%#v error=%v", candidate, err)
			}
		})
	}
}

func TestPostgresRepositoryUsesAuthoritativeNonceConsumer(t *testing.T) {
	evidence := validEvidence()
	command := ConsumeNonceCommand{
		APIKeyID:           testAPIKeyID,
		MerchantID:         testMerchantID,
		StoreID:            testStoreID,
		APIKeyVersion:      1,
		MerchantVersion:    2,
		StoreVersion:       3,
		KeyID:              testKeyID,
		ClientIP:           testClientIP,
		RequestTimestamp:   testTimestamp,
		RequiredPermission: testPermission,
		NonceHash:          evidence.NonceHash,
	}
	queryer := &postgresQueryerStub{
		query: func(
			_ context.Context,
			query string,
			args ...any,
		) pgx.Row {
			normalized := strings.Join(strings.Fields(query), " ")
			for _, fragment := range []string{
				"auth.consume_api_hmac_nonce(",
				"result.result_status",
				"result.result_created_at",
				"result.result_expires_at",
			} {
				if !strings.Contains(normalized, fragment) {
					t.Fatalf("consume SQL missing %q: %s", fragment, query)
				}
			}
			if strings.Contains(normalized, "INSERT ") ||
				len(args) != 11 ||
				args[0] != testAPIKeyID ||
				args[1] != testMerchantID ||
				args[2] != testStoreID ||
				args[3] != int64(1) ||
				args[4] != int64(2) ||
				args[5] != int64(3) ||
				args[6] != testKeyID ||
				args[7] != testClientIP.String() ||
				args[8] != testTimestamp ||
				args[9] != testPermission ||
				!bytes.Equal(
					args[10].([]byte),
					evidence.NonceHash[:],
				) {
				t.Fatalf("unsafe consume SQL=%s args=%#v", query, args)
			}
			return postgresRowFunc(func(dest ...any) error {
				*dest[0].(*string) = "REPLAYED"
				*dest[1].(*sql.NullTime) = sql.NullTime{
					Time:  testCreatedAt,
					Valid: true,
				}
				*dest[2].(*sql.NullTime) = sql.NullTime{
					Time:  testExpiresAt,
					Valid: true,
				}
				return nil
			})
		},
	}
	repository, err := NewPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.ConsumeNonce(
		context.Background(),
		command,
	)
	if err != nil ||
		result.Status != ConsumeNonceStatusReplay ||
		!result.CreatedAt.Equal(testCreatedAt) ||
		!result.ExpiresAt.Equal(testExpiresAt) {
		t.Fatalf("result=%#v error=%v", result, err)
	}
}

func TestPostgresRepositoryMapsQueryAndShapeFailures(t *testing.T) {
	t.Run("query error", func(t *testing.T) {
		repository, err := NewPostgresRepository(
			&postgresQueryerStub{
				query: func(
					context.Context,
					string,
					...any,
				) pgx.Row {
					return postgresRowFunc(func(...any) error {
						return errTestDependency
					})
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		_, err = repository.LookupCredential(
			context.Background(),
			LookupCommand{
				KeyID:            testKeyID,
				ClientIP:         testClientIP,
				RequestTimestamp: testTimestamp,
			},
		)
		if !errors.Is(err, ErrAuthDependencyUnavailable) {
			t.Fatalf("error=%v", err)
		}
	})

	t.Run("invalid consume timestamps", func(t *testing.T) {
		repository, err := NewPostgresRepository(
			&postgresQueryerStub{
				query: func(
					context.Context,
					string,
					...any,
				) pgx.Row {
					return postgresRowFunc(func(dest ...any) error {
						*dest[0].(*string) = "CONSUMED"
						*dest[1].(*sql.NullTime) = sql.NullTime{
							Time:  time.Time{},
							Valid: true,
						}
						*dest[2].(*sql.NullTime) = sql.NullTime{
							Time:  testExpiresAt,
							Valid: true,
						}
						return nil
					})
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		evidence := validEvidence()
		_, err = repository.ConsumeNonce(
			context.Background(),
			ConsumeNonceCommand{
				APIKeyID:           testAPIKeyID,
				MerchantID:         testMerchantID,
				StoreID:            testStoreID,
				APIKeyVersion:      1,
				MerchantVersion:    2,
				StoreVersion:       3,
				KeyID:              testKeyID,
				ClientIP:           testClientIP,
				RequestTimestamp:   testTimestamp,
				RequiredPermission: testPermission,
				NonceHash:          evidence.NonceHash,
			},
		)
		if !errors.Is(err, ErrInvalidRepositoryResult) {
			t.Fatalf("error=%v", err)
		}
	})
}

func assignEligibleCredentialRow(dest ...any) error {
	*dest[0].(*bool) = true
	*dest[1].(*bool) = true
	*dest[2].(*sql.NullString) = sql.NullString{
		String: testAPIKeyID,
		Valid:  true,
	}
	*dest[3].(*sql.NullString) = sql.NullString{
		String: testMerchantID,
		Valid:  true,
	}
	*dest[4].(*sql.NullString) = sql.NullString{
		String: testStoreID,
		Valid:  true,
	}
	*dest[5].(*sql.NullInt64) = sql.NullInt64{Int64: 1, Valid: true}
	*dest[6].(*sql.NullInt64) = sql.NullInt64{Int64: 2, Valid: true}
	*dest[7].(*sql.NullInt64) = sql.NullInt64{Int64: 3, Valid: true}
	*dest[8].(*sql.NullString) = sql.NullString{
		String: testKeyID,
		Valid:  true,
	}
	*dest[9].(*[]string) = []string{testPermission}
	*dest[10].(*sql.NullInt64) = sql.NullInt64{
		Int64: 1,
		Valid: true,
	}
	*dest[11].(*sql.NullInt64) = sql.NullInt64{
		Int64: 4,
		Valid: true,
	}
	*dest[12].(*[]byte) = []byte{1, 2, 3}
	*dest[13].(*[]byte) = []byte("123456789012")
	return nil
}
