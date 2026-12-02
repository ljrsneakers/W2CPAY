package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	postgresStepUpUserID     = "019fb001-1234-7123-8123-1234567890ab"
	postgresStepUpSessionID  = "019fb002-1234-7123-8123-1234567890ab"
	postgresStepUpMethodID   = "019fb003-1234-7123-8123-1234567890ab"
	postgresStepUpResourceID = "550e8400-e29b-41d4-a716-446655440000"
)

type adminStepUpPostgresRowFunc func(dest ...any) error

func (row adminStepUpPostgresRowFunc) Scan(dest ...any) error {
	return row(dest...)
}

type adminStepUpPostgresQueryerStub struct {
	row       pgx.Row
	ctx       context.Context
	query     string
	args      []any
	callCount int
}

func (queryer *adminStepUpPostgresQueryerStub) QueryRow(
	ctx context.Context,
	query string,
	args ...any,
) pgx.Row {
	queryer.callCount++
	queryer.ctx = ctx
	queryer.query = query
	queryer.args = append([]any(nil), args...)
	return queryer.row
}

func TestNewPostgresAdminStepUpStoreRejectsNilAndTypedNilQueryers(
	t *testing.T,
) {
	if store, err := NewPostgresAdminStepUpStore(nil); store != nil ||
		!errors.Is(err, ErrInvalidAdminStepUpStoreConfig) {
		t.Fatalf("nil queryer: store=%#v error=%v", store, err)
	}

	var typedNil *adminStepUpPostgresQueryerStub
	if store, err := NewPostgresAdminStepUpStore(typedNil); store != nil ||
		!errors.Is(err, ErrInvalidAdminStepUpStoreConfig) {
		t.Fatalf("typed-nil queryer: store=%#v error=%v", store, err)
	}
}

func TestPostgresAdminStepUpStoreCreateProtocol(t *testing.T) {
	ctx := context.WithValue(context.Background(), struct{}{}, "create")
	expiresAt := time.Date(
		2026,
		7,
		29,
		22,
		30,
		0,
		0,
		time.FixedZone("UTC+8", 8*60*60),
	)
	queryer := &adminStepUpPostgresQueryerStub{
		row: adminStepUpPostgresRowFunc(func(dest ...any) error {
			if len(dest) != 3 {
				t.Fatalf("scan destinations=%d", len(dest))
			}
			*dest[0].(*string) = adminStepUpCreateStatusCreated
			*dest[1].(*time.Time) = expiresAt
			*dest[2].(*bool) = true
			return nil
		}),
	}
	store := mustNewPostgresAdminStepUpStore(t, queryer)
	principal := validPostgresAdminStepUpPrincipal()
	binding := validPostgresAdminStepUpBinding()
	challengeHash := postgresAdminStepUpHash(0x21)
	browserBindingHash := postgresAdminStepUpHash(0x22)

	result, err := store.createAdminStepUpChallenge(
		ctx,
		principal,
		binding,
		challengeHash,
		browserBindingHash,
		netip.MustParseAddr("::ffff:192.0.2.121"),
		300,
		5,
	)
	if err != nil {
		t.Fatalf("create challenge: %v", err)
	}
	if result.Status != adminStepUpCreateStatusCreated ||
		!result.HasExpiresAt ||
		!result.ExpiresAt.Equal(expiresAt) ||
		result.ExpiresAt.Location() != time.UTC {
		t.Fatalf("create result=%#v", result)
	}
	if queryer.callCount != 1 || queryer.ctx != ctx {
		t.Fatalf("query calls=%d context=%#v", queryer.callCount, queryer.ctx)
	}
	assertPostgresAdminStepUpSQL(
		t,
		queryer.query,
		"FROM auth.create_admin_step_up_challenge("+
			" $1::uuid, $2::uuid, $3::varchar, $4::varchar,"+
			" $5::uuid, $6::bytea, $7::bytea, $8::bytea,"+
			" $9::inet, $10::integer, $11::integer ) AS step_up",
	)
	assertPostgresAdminStepUpArgs(
		t,
		queryer.args,
		[]any{
			principal.UserID,
			principal.SessionID,
			binding.ActionCode,
			binding.ResourceType,
			binding.ResourceID,
			binding.RequestHash[:],
			challengeHash[:],
			browserBindingHash[:],
			"192.0.2.121",
			300,
			5,
		},
	)
}

func TestPostgresAdminStepUpStoreLoadReadyProtocol(t *testing.T) {
	ctx := context.WithValue(context.Background(), struct{}{}, "load")
	expiresAt := time.Date(
		2026,
		7,
		29,
		23,
		0,
		0,
		0,
		time.FixedZone("UTC-7", -7*60*60),
	)
	ciphertext := bytes.Repeat(
		[]byte{0x31},
		MinTOTPSecretSize+mfaSecretTagSize,
	)
	nonce := bytes.Repeat([]byte{0x32}, MFASecretNonceSize)
	queryer := &adminStepUpPostgresQueryerStub{
		row: adminStepUpPostgresRowFunc(func(dest ...any) error {
			if len(dest) != 21 {
				t.Fatalf("scan destinations=%d", len(dest))
			}
			*dest[0].(*string) = adminStepUpLoadStatusReady
			*dest[1].(*string) = postgresStepUpUserID
			*dest[2].(*string) = postgresStepUpSessionID
			*dest[3].(*string) = postgresStepUpMethodID
			*dest[4].(*[]byte) = append([]byte(nil), ciphertext...)
			*dest[5].(*[]byte) = append([]byte(nil), nonce...)
			*dest[6].(*int32) = 4
			*dest[7].(*time.Time) = expiresAt
			*dest[8].(*int) = 2
			*dest[9].(*int) = 5
			*dest[10].(*int64) = 9
			for index := 11; index < len(dest); index++ {
				*dest[index].(*bool) = true
			}
			return nil
		}),
	}
	store := mustNewPostgresAdminStepUpStore(t, queryer)
	principal := validPostgresAdminStepUpPrincipal()
	challengeHash := postgresAdminStepUpHash(0x33)
	browserBindingHash := postgresAdminStepUpHash(0x34)

	result, err := store.loadAdminStepUpChallenge(
		ctx,
		principal,
		challengeHash,
		browserBindingHash,
		netip.MustParseAddr("2001:db8::121"),
	)
	if err != nil {
		t.Fatalf("load challenge: %v", err)
	}
	if result.Status != adminStepUpLoadStatusReady ||
		result.UserID != postgresStepUpUserID ||
		result.SessionID != postgresStepUpSessionID ||
		result.MFAMethodID != postgresStepUpMethodID ||
		!bytes.Equal(result.SecretCiphertext, ciphertext) ||
		!bytes.Equal(result.SecretNonce, nonce) ||
		result.SecretKeyVersion != 4 ||
		!result.ExpiresAt.Equal(expiresAt) ||
		result.ExpiresAt.Location() != time.UTC ||
		result.AttemptCount != 2 ||
		result.MaxAttempts != 5 ||
		result.CredentialVersion != 9 ||
		!result.HasUserID ||
		!result.HasSessionID ||
		!result.HasMFAMethodID ||
		!result.HasSecretCiphertext ||
		!result.HasSecretNonce ||
		!result.HasSecretKeyVersion ||
		!result.HasExpiresAt ||
		!result.HasAttemptCount ||
		!result.HasMaxAttempts ||
		!result.HasCredentialVersion {
		t.Fatalf("load result=%#v", result)
	}
	if queryer.callCount != 1 || queryer.ctx != ctx {
		t.Fatalf("query calls=%d context=%#v", queryer.callCount, queryer.ctx)
	}
	assertPostgresAdminStepUpSQL(
		t,
		queryer.query,
		"FROM auth.load_admin_step_up_challenge("+
			" $1::bytea, $2::bytea, $3::uuid, $4::uuid,"+
			" $5::inet ) AS step_up",
	)
	assertPostgresAdminStepUpArgs(
		t,
		queryer.args,
		[]any{
			challengeHash[:],
			browserBindingHash[:],
			principal.UserID,
			principal.SessionID,
			"2001:db8::121",
		},
	)
}

func TestPostgresAdminStepUpStoreRecordsFailureProtocol(t *testing.T) {
	queryer := &adminStepUpPostgresQueryerStub{
		row: adminStepUpPostgresRowFunc(func(dest ...any) error {
			if len(dest) != 3 {
				t.Fatalf("scan destinations=%d", len(dest))
			}
			*dest[0].(*string) = adminStepUpFailureStatusRecorded
			*dest[1].(*int) = 3
			*dest[2].(*bool) = true
			return nil
		}),
	}
	store := mustNewPostgresAdminStepUpStore(t, queryer)
	principal := validPostgresAdminStepUpPrincipal()
	challengeHash := postgresAdminStepUpHash(0x41)
	browserBindingHash := postgresAdminStepUpHash(0x42)

	result, err := store.recordAdminStepUpFailure(
		context.Background(),
		principal,
		challengeHash,
		browserBindingHash,
		netip.MustParseAddr("::ffff:192.0.2.122"),
	)
	if err != nil {
		t.Fatalf("record failure: %v", err)
	}
	if result.Status != adminStepUpFailureStatusRecorded ||
		result.AttemptCount != 3 ||
		!result.HasAttemptCount {
		t.Fatalf("failure result=%#v", result)
	}
	assertPostgresAdminStepUpSQL(
		t,
		queryer.query,
		"FROM auth.record_admin_step_up_failure("+
			" $1::bytea, $2::bytea, $3::uuid, $4::uuid,"+
			" $5::inet ) AS step_up",
	)
	assertPostgresAdminStepUpArgs(
		t,
		queryer.args,
		[]any{
			challengeHash[:],
			browserBindingHash[:],
			principal.UserID,
			principal.SessionID,
			"192.0.2.122",
		},
	)
}

func TestPostgresAdminStepUpStoreCompletesProtocol(t *testing.T) {
	expiresAt := time.Date(
		2026,
		7,
		29,
		23,
		30,
		0,
		0,
		time.FixedZone("UTC+9", 9*60*60),
	)
	queryer := &adminStepUpPostgresQueryerStub{
		row: adminStepUpPostgresRowFunc(func(dest ...any) error {
			if len(dest) != 3 {
				t.Fatalf("scan destinations=%d", len(dest))
			}
			*dest[0].(*string) = adminStepUpCompleteStatusCompleted
			*dest[1].(*time.Time) = expiresAt
			*dest[2].(*bool) = true
			return nil
		}),
	}
	store := mustNewPostgresAdminStepUpStore(t, queryer)
	principal := validPostgresAdminStepUpPrincipal()
	challengeHash := postgresAdminStepUpHash(0x51)
	browserBindingHash := postgresAdminStepUpHash(0x52)
	proofHash := postgresAdminStepUpHash(0x53)

	result, err := store.completeAdminStepUpChallenge(
		context.Background(),
		principal,
		challengeHash,
		browserBindingHash,
		netip.MustParseAddr("2001:db8::122"),
		5_948_928,
		proofHash,
		120,
	)
	if err != nil {
		t.Fatalf("complete challenge: %v", err)
	}
	if result.Status != adminStepUpCompleteStatusCompleted ||
		!result.HasExpiresAt ||
		!result.ExpiresAt.Equal(expiresAt) ||
		result.ExpiresAt.Location() != time.UTC {
		t.Fatalf("complete result=%#v", result)
	}
	assertPostgresAdminStepUpSQL(
		t,
		queryer.query,
		"FROM auth.complete_admin_step_up_challenge("+
			" $1::bytea, $2::bytea, $3::uuid, $4::uuid,"+
			" $5::inet, $6::bigint, $7::bytea, $8::integer ) AS step_up",
	)
	assertPostgresAdminStepUpArgs(
		t,
		queryer.args,
		[]any{
			challengeHash[:],
			browserBindingHash[:],
			principal.UserID,
			principal.SessionID,
			"2001:db8::122",
			int64(5_948_928),
			proofHash[:],
			120,
		},
	)
}

func TestPostgresAdminStepUpStorePreservesNullRejectionEnvelopes(
	t *testing.T,
) {
	principal := validPostgresAdminStepUpPrincipal()
	binding := validPostgresAdminStepUpBinding()
	challengeHash := postgresAdminStepUpHash(0x61)
	browserBindingHash := postgresAdminStepUpHash(0x62)
	proofHash := postgresAdminStepUpHash(0x63)
	ip := netip.MustParseAddr("192.0.2.123")
	coalescedEpoch := time.Unix(0, 0).In(
		time.FixedZone("not-UTC", 5*60*60),
	)

	t.Run("create", func(t *testing.T) {
		queryer := &adminStepUpPostgresQueryerStub{
			row: adminStepUpPostgresRowFunc(func(dest ...any) error {
				*dest[0].(*string) = "REJECTED"
				*dest[1].(*time.Time) = coalescedEpoch
				*dest[2].(*bool) = false
				return nil
			}),
		}
		store := mustNewPostgresAdminStepUpStore(t, queryer)
		result, err := store.createAdminStepUpChallenge(
			context.Background(),
			principal,
			binding,
			challengeHash,
			browserBindingHash,
			ip,
			300,
			5,
		)
		if err != nil || result.Status != "REJECTED" ||
			result.HasExpiresAt || !result.ExpiresAt.IsZero() {
			t.Fatalf("result=%#v error=%v", result, err)
		}
	})

	t.Run("load", func(t *testing.T) {
		queryer := &adminStepUpPostgresQueryerStub{
			row: adminStepUpPostgresRowFunc(func(dest ...any) error {
				*dest[0].(*string) = "REJECTED"
				*dest[7].(*time.Time) = coalescedEpoch
				return nil
			}),
		}
		store := mustNewPostgresAdminStepUpStore(t, queryer)
		result, err := store.loadAdminStepUpChallenge(
			context.Background(),
			principal,
			challengeHash,
			browserBindingHash,
			ip,
		)
		if err != nil || result.Status != "REJECTED" ||
			!zeroAdminStepUpLoadResult(result) {
			t.Fatalf("result=%#v error=%v", result, err)
		}
	})

	t.Run("failure", func(t *testing.T) {
		queryer := &adminStepUpPostgresQueryerStub{
			row: adminStepUpPostgresRowFunc(func(dest ...any) error {
				*dest[0].(*string) = "REJECTED"
				return nil
			}),
		}
		store := mustNewPostgresAdminStepUpStore(t, queryer)
		result, err := store.recordAdminStepUpFailure(
			context.Background(),
			principal,
			challengeHash,
			browserBindingHash,
			ip,
		)
		if err != nil || result.Status != "REJECTED" ||
			result.HasAttemptCount || result.AttemptCount != 0 {
			t.Fatalf("result=%#v error=%v", result, err)
		}
	})

	t.Run("complete", func(t *testing.T) {
		queryer := &adminStepUpPostgresQueryerStub{
			row: adminStepUpPostgresRowFunc(func(dest ...any) error {
				*dest[0].(*string) = "TOTP_REPLAY"
				*dest[1].(*time.Time) = coalescedEpoch
				*dest[2].(*bool) = false
				return nil
			}),
		}
		store := mustNewPostgresAdminStepUpStore(t, queryer)
		result, err := store.completeAdminStepUpChallenge(
			context.Background(),
			principal,
			challengeHash,
			browserBindingHash,
			ip,
			5_948_929,
			proofHash,
			120,
		)
		if err != nil || result.Status != "TOTP_REPLAY" ||
			result.HasExpiresAt || !result.ExpiresAt.IsZero() {
			t.Fatalf("result=%#v error=%v", result, err)
		}
	})
}

func TestPostgresAdminStepUpStoreLoadUsesReservedInvalidDigestLookup(
	t *testing.T,
) {
	queryer := &adminStepUpPostgresQueryerStub{
		row: adminStepUpPostgresRowFunc(func(dest ...any) error {
			*dest[0].(*string) = "INVALID_INPUT"
			*dest[7].(*time.Time) = time.Unix(0, 0)
			return nil
		}),
	}
	store := mustNewPostgresAdminStepUpStore(t, queryer)
	principal := validPostgresAdminStepUpPrincipal()
	zeroHash := [sha256.Size]byte{}

	result, err := store.loadAdminStepUpChallenge(
		context.Background(),
		principal,
		zeroHash,
		zeroHash,
		netip.MustParseAddr("192.0.2.126"),
	)
	if err != nil || result.Status != "INVALID_INPUT" ||
		!zeroAdminStepUpLoadResult(result) {
		t.Fatalf("result=%#v error=%v", result, err)
	}
	if queryer.callCount != 1 {
		t.Fatalf("query count=%d", queryer.callCount)
	}
	if len(queryer.args) != 5 {
		t.Fatalf("arguments=%#v", queryer.args)
	}
	for _, index := range []int{0, 1} {
		digest, ok := queryer.args[index].([]byte)
		if !ok || len(digest) != sha256.Size ||
			!bytes.Equal(digest, make([]byte, sha256.Size)) {
			t.Fatalf("digest argument %d=%#v", index+1, queryer.args[index])
		}
	}
}

func TestPostgresAdminStepUpStoreRejectsMalformedCommandsBeforeQuery(
	t *testing.T,
) {
	validPrincipal := validPostgresAdminStepUpPrincipal()
	validBinding := validPostgresAdminStepUpBinding()
	challengeHash := postgresAdminStepUpHash(0x71)
	browserBindingHash := postgresAdminStepUpHash(0x72)
	proofHash := postgresAdminStepUpHash(0x73)
	validIP := netip.MustParseAddr("192.0.2.124")
	invalidIP := netip.Addr{}

	type invalidCase struct {
		name   string
		invoke func(*PostgresAdminStepUpStore) error
	}
	cases := []invalidCase{
		{
			name: "create malformed principal",
			invoke: func(store *PostgresAdminStepUpStore) error {
				principal := validPrincipal
				principal.UserID = "not-a-uuid"
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					principal,
					validBinding,
					challengeHash,
					browserBindingHash,
					validIP,
					300,
					5,
				)
				return err
			},
		},
		{
			name: "load malformed principal",
			invoke: func(store *PostgresAdminStepUpStore) error {
				principal := validPrincipal
				principal.SessionID = "not-a-uuid"
				_, err := store.loadAdminStepUpChallenge(
					context.Background(),
					principal,
					challengeHash,
					browserBindingHash,
					validIP,
				)
				return err
			},
		},
		{
			name: "failure nil authorization",
			invoke: func(store *PostgresAdminStepUpStore) error {
				principal := validPrincipal
				principal.Authorization = nil
				_, err := store.recordAdminStepUpFailure(
					context.Background(),
					principal,
					challengeHash,
					browserBindingHash,
					validIP,
				)
				return err
			},
		},
		{
			name: "complete malformed principal",
			invoke: func(store *PostgresAdminStepUpStore) error {
				principal := validPrincipal
				principal.SessionID = "not-a-uuid"
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					principal,
					challengeHash,
					browserBindingHash,
					validIP,
					5_948_930,
					proofHash,
					120,
				)
				return err
			},
		},
		{
			name: "create malformed binding",
			invoke: func(store *PostgresAdminStepUpStore) error {
				binding := validBinding
				binding.RequestHash = [sha256.Size]byte{}
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					binding,
					challengeHash,
					browserBindingHash,
					validIP,
					300,
					5,
				)
				return err
			},
		},
		{
			name: "create zero challenge hash",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					validBinding,
					[sha256.Size]byte{},
					browserBindingHash,
					validIP,
					300,
					5,
				)
				return err
			},
		},
		{
			name: "create zero browser-binding hash",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					validBinding,
					challengeHash,
					[sha256.Size]byte{},
					validIP,
					300,
					5,
				)
				return err
			},
		},
		{
			name: "failure zero challenge hash",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.recordAdminStepUpFailure(
					context.Background(),
					validPrincipal,
					[sha256.Size]byte{},
					browserBindingHash,
					validIP,
				)
				return err
			},
		},
		{
			name: "failure zero browser-binding hash",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.recordAdminStepUpFailure(
					context.Background(),
					validPrincipal,
					challengeHash,
					[sha256.Size]byte{},
					validIP,
				)
				return err
			},
		},
		{
			name: "complete zero challenge hash",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					[sha256.Size]byte{},
					browserBindingHash,
					validIP,
					5_948_930,
					proofHash,
					120,
				)
				return err
			},
		},
		{
			name: "complete zero browser-binding hash",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					challengeHash,
					[sha256.Size]byte{},
					validIP,
					5_948_930,
					proofHash,
					120,
				)
				return err
			},
		},
		{
			name: "complete zero proof hash",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					challengeHash,
					browserBindingHash,
					validIP,
					5_948_930,
					[sha256.Size]byte{},
					120,
				)
				return err
			},
		},
		{
			name: "create invalid IP",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					validBinding,
					challengeHash,
					browserBindingHash,
					invalidIP,
					300,
					5,
				)
				return err
			},
		},
		{
			name: "load zoned IP",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.loadAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					challengeHash,
					browserBindingHash,
					netip.MustParseAddr("fe80::1%eth0"),
				)
				return err
			},
		},
		{
			name: "failure invalid IP",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.recordAdminStepUpFailure(
					context.Background(),
					validPrincipal,
					challengeHash,
					browserBindingHash,
					invalidIP,
				)
				return err
			},
		},
		{
			name: "complete invalid IP",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					challengeHash,
					browserBindingHash,
					invalidIP,
					5_948_930,
					proofHash,
					120,
				)
				return err
			},
		},
		{
			name: "create TTL below minimum",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					validBinding,
					challengeHash,
					browserBindingHash,
					validIP,
					29,
					5,
				)
				return err
			},
		},
		{
			name: "create TTL above maximum",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					validBinding,
					challengeHash,
					browserBindingHash,
					validIP,
					301,
					5,
				)
				return err
			},
		},
		{
			name: "create max attempts below minimum",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					validBinding,
					challengeHash,
					browserBindingHash,
					validIP,
					300,
					0,
				)
				return err
			},
		},
		{
			name: "create max attempts above maximum",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					validBinding,
					challengeHash,
					browserBindingHash,
					validIP,
					300,
					6,
				)
				return err
			},
		},
		{
			name: "complete negative timestep",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					challengeHash,
					browserBindingHash,
					validIP,
					-1,
					proofHash,
					120,
				)
				return err
			},
		},
		{
			name: "complete grant TTL below minimum",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					challengeHash,
					browserBindingHash,
					validIP,
					5_948_930,
					proofHash,
					29,
				)
				return err
			},
		},
		{
			name: "complete grant TTL above maximum",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					validPrincipal,
					challengeHash,
					browserBindingHash,
					validIP,
					5_948_930,
					proofHash,
					121,
				)
				return err
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			queryer := &adminStepUpPostgresQueryerStub{
				row: adminStepUpPostgresRowFunc(func(...any) error {
					return errors.New("query must not run")
				}),
			}
			store := mustNewPostgresAdminStepUpStore(t, queryer)

			err := testCase.invoke(store)
			if !errors.Is(err, ErrInvalidAdminStepUpStoreCommand) {
				t.Fatalf("error=%v", err)
			}
			if queryer.callCount != 0 {
				t.Fatalf("query count=%d", queryer.callCount)
			}
		})
	}
}

func TestPostgresAdminStepUpStoreWrapsQueryErrorsWithoutLeakingDetails(
	t *testing.T,
) {
	const databaseDetail = "secret database detail that must not escape"
	principal := validPostgresAdminStepUpPrincipal()
	binding := validPostgresAdminStepUpBinding()
	challengeHash := postgresAdminStepUpHash(0x81)
	browserBindingHash := postgresAdminStepUpHash(0x82)
	proofHash := postgresAdminStepUpHash(0x83)
	ip := netip.MustParseAddr("192.0.2.125")

	cases := []struct {
		name   string
		invoke func(*PostgresAdminStepUpStore) error
	}{
		{
			name: "create",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.createAdminStepUpChallenge(
					context.Background(),
					principal,
					binding,
					challengeHash,
					browserBindingHash,
					ip,
					300,
					5,
				)
				return err
			},
		},
		{
			name: "load",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.loadAdminStepUpChallenge(
					context.Background(),
					principal,
					challengeHash,
					browserBindingHash,
					ip,
				)
				return err
			},
		},
		{
			name: "failure",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.recordAdminStepUpFailure(
					context.Background(),
					principal,
					challengeHash,
					browserBindingHash,
					ip,
				)
				return err
			},
		},
		{
			name: "complete",
			invoke: func(store *PostgresAdminStepUpStore) error {
				_, err := store.completeAdminStepUpChallenge(
					context.Background(),
					principal,
					challengeHash,
					browserBindingHash,
					ip,
					5_948_931,
					proofHash,
					120,
				)
				return err
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			queryer := &adminStepUpPostgresQueryerStub{
				row: adminStepUpPostgresRowFunc(func(...any) error {
					return errors.New(databaseDetail)
				}),
			}
			store := mustNewPostgresAdminStepUpStore(t, queryer)

			err := testCase.invoke(store)
			if !errors.Is(err, ErrAdminStepUpStoreUnavailable) {
				t.Fatalf("error=%v", err)
			}
			if strings.Contains(err.Error(), databaseDetail) {
				t.Fatalf("database detail leaked: %v", err)
			}
			if queryer.callCount != 1 {
				t.Fatalf("query count=%d", queryer.callCount)
			}
		})
	}
}

func mustNewPostgresAdminStepUpStore(
	t *testing.T,
	queryer adminStepUpRowQuerier,
) *PostgresAdminStepUpStore {
	t.Helper()
	store, err := NewPostgresAdminStepUpStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return store
}

func validPostgresAdminStepUpPrincipal() AdminRequestPrincipal {
	return AdminRequestPrincipal{
		UserID:        postgresStepUpUserID,
		SessionID:     postgresStepUpSessionID,
		Authorization: &Authorization{},
	}
}

func validPostgresAdminStepUpBinding() AdminStepUpBinding {
	return AdminStepUpBinding{
		ActionCode:   "invoice.manual_review",
		ResourceType: "INVOICE",
		ResourceID:   postgresStepUpResourceID,
		RequestHash:  postgresAdminStepUpHash(0x11),
	}
}

func postgresAdminStepUpHash(value byte) [sha256.Size]byte {
	var result [sha256.Size]byte
	for index := range result {
		result[index] = value
	}
	return result
}

func assertPostgresAdminStepUpSQL(
	t *testing.T,
	query string,
	expected string,
) {
	t.Helper()
	normalized := strings.Join(strings.Fields(query), " ")
	if !strings.Contains(normalized, expected) {
		t.Fatalf("SQL signature mismatch:\ngot:  %s\nwant: %s", normalized, expected)
	}
}

func assertPostgresAdminStepUpArgs(
	t *testing.T,
	actual []any,
	expected []any,
) {
	t.Helper()
	if len(actual) != len(expected) {
		t.Fatalf("argument count=%d want=%d: %#v", len(actual), len(expected), actual)
	}
	for index := range expected {
		actualBytes, actualIsBytes := actual[index].([]byte)
		expectedBytes, expectedIsBytes := expected[index].([]byte)
		if actualIsBytes || expectedIsBytes {
			if !actualIsBytes || !expectedIsBytes ||
				!bytes.Equal(actualBytes, expectedBytes) {
				t.Fatalf(
					"argument %d=%#v want=%#v",
					index+1,
					actual[index],
					expected[index],
				)
			}
			continue
		}
		if actual[index] != expected[index] {
			t.Fatalf(
				"argument %d=%#v want=%#v",
				index+1,
				actual[index],
				expected[index],
			)
		}
	}
}
