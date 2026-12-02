package auth

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	testAdminSessionID   = "019fa812-1234-7123-8123-1234567890ab"
	testAdminFamilyID    = "019fa813-1234-7123-8123-1234567890ab"
	testAdminRefreshID   = "019fa814-1234-7123-8123-1234567890ab"
	testAdminChallengeID = "019fa815-1234-7123-8123-1234567890ab"
	testAdminRefreshID2  = "019fa816-1234-7123-8123-1234567890ab"
)

type adminSessionRowFunc func(dest ...any) error

func (row adminSessionRowFunc) Scan(dest ...any) error {
	return row(dest...)
}

type adminSessionQueryerStub struct {
	row       pgx.Row
	ctx       context.Context
	sql       string
	args      []any
	callCount int
}

func (queryer *adminSessionQueryerStub) QueryRow(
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

func validCreateSessionInput() CreateAdminSessionInput {
	now := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	var refreshHash [32]byte
	var userAgentHash [32]byte
	for index := range refreshHash {
		refreshHash[index] = 0x41
		userAgentHash[index] = 0x42
	}
	return CreateAdminSessionInput{
		UserID:            testAdminUserID,
		CredentialVersion: 1,
		ChallengeID:       testAdminChallengeID,
		SessionID:         testAdminSessionID,
		FamilyID:          testAdminFamilyID,
		RefreshTokenID:    testAdminRefreshID,
		RefreshTokenHash:  refreshHash,
		RequestIP:         netip.MustParseAddr("192.0.2.30"),
		UserAgentHash:     userAgentHash,
		MFASatisfiedAt:    now,
		SessionExpiresAt:  now.Add(24 * time.Hour),
		RefreshExpiresAt:  now.Add(12 * time.Hour),
	}
}

func TestPostgresAdminSessionStoreCreateProtocol(t *testing.T) {
	queryer := &adminSessionQueryerStub{row: adminSessionRowFunc(func(dest ...any) error {
		*dest[0].(*string) = AdminSessionCreateCreated
		*dest[1].(*string) = testAdminSessionID
		*dest[2].(*string) = testAdminRefreshID
		return nil
	})}
	store, err := newPostgresAdminSessionStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	result, err := store.Create(context.Background(), validCreateSessionInput())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if result.Status != AdminSessionCreateCreated ||
		result.SessionID != testAdminSessionID ||
		result.RefreshTokenID != testAdminRefreshID ||
		queryer.callCount != 1 ||
		len(queryer.args) != 13 ||
		queryer.args[2] != testAdminChallengeID {
		t.Fatalf("unexpected create result: %#v, args=%#v", result, queryer.args)
	}
}

func TestPostgresAdminSessionStoreRejectsProtocolConfusion(t *testing.T) {
	queryer := &adminSessionQueryerStub{row: adminSessionRowFunc(func(dest ...any) error {
		*dest[0].(*string) = AdminSessionCreateCreated
		*dest[1].(*string) = testAdminFamilyID
		*dest[2].(*string) = testAdminRefreshID
		return nil
	})}
	store, err := newPostgresAdminSessionStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if _, err := store.Create(
		context.Background(),
		validCreateSessionInput(),
	); !errors.Is(err, ErrAdminSessionStoreUnavailable) {
		t.Fatalf("error = %v", err)
	}
}

func validHashOnlyRefreshInput() RotateAdminRefreshByHashInput {
	now := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	var presentedHash [32]byte
	var replacementHash [32]byte
	var userAgentHash [32]byte
	for index := range presentedHash {
		presentedHash[index] = 0x51
		replacementHash[index] = 0x52
		userAgentHash[index] = 0x53
	}
	return RotateAdminRefreshByHashInput{
		PresentedTokenHash:  presentedHash,
		NewRefreshTokenID:   testAdminRefreshID2,
		NewRefreshTokenHash: replacementHash,
		NewRefreshExpiresAt: now.Add(24 * time.Hour),
		RequestIP:           netip.MustParseAddr("2001:db8::30"),
		UserAgentHash:       userAgentHash,
	}
}

func validHashOnlyLogoutInput() RevokeAdminSessionByRefreshHashInput {
	var presentedHash [32]byte
	var userAgentHash [32]byte
	for index := range presentedHash {
		presentedHash[index] = 0x61
		userAgentHash[index] = 0x62
	}
	return RevokeAdminSessionByRefreshHashInput{
		PresentedTokenHash: presentedHash,
		RequestIP:          netip.MustParseAddr("2001:db8::31"),
		UserAgentHash:      userAgentHash,
	}
}

func TestPostgresAdminSessionStoreRotatesByHashWithoutCallerScope(t *testing.T) {
	input := validHashOnlyRefreshInput()
	effectiveExpiry := input.NewRefreshExpiresAt.Add(-time.Hour)
	queryer := &adminSessionQueryerStub{row: adminSessionRowFunc(func(dest ...any) error {
		*dest[0].(*string) = AdminSessionRotateRotated
		*dest[1].(*string) = testAdminUserID
		*dest[2].(*string) = testAdminSessionID
		*dest[3].(*string) = testAdminFamilyID
		*dest[4].(*string) = testAdminRefreshID2
		*dest[5].(*time.Time) = effectiveExpiry
		for index := 6; index <= 10; index++ {
			*dest[index].(*bool) = true
		}
		return nil
	})}
	store, err := newPostgresAdminSessionStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	result, err := store.RotateRefreshByHash(context.Background(), input)
	if err != nil {
		t.Fatalf("rotate by hash: %v", err)
	}
	if result.Status != AdminSessionRotateRotated ||
		result.UserID != testAdminUserID ||
		result.SessionID != testAdminSessionID ||
		result.FamilyID != testAdminFamilyID ||
		result.RefreshTokenID != testAdminRefreshID2 ||
		!result.RefreshExpiresAt.Equal(effectiveExpiry) {
		t.Fatalf("unexpected rotation result: %#v", result)
	}
	if queryer.callCount != 1 || len(queryer.args) != 6 {
		t.Fatalf("query arguments = %#v", queryer.args)
	}
	if queryer.args[1] != testAdminRefreshID2 {
		t.Fatalf("new token ID argument = %#v", queryer.args[1])
	}
	for _, argument := range queryer.args {
		if argument == testAdminSessionID || argument == testAdminFamilyID {
			t.Fatal("hash-only refresh leaked caller-supplied scope into query")
		}
	}
}

func TestPostgresAdminSessionStoreHashOnlyRefreshRejectionsHideIdentity(
	t *testing.T,
) {
	for _, status := range []string{
		AdminSessionRotateReuseDetected,
		AdminSessionRotateTokenNotFound,
		AdminSessionRotateCompromised,
		AdminSessionRotateRevoked,
		AdminSessionRotateSessionExpired,
		AdminSessionRotateUserInactive,
		AdminSessionRotateTokenRevoked,
		AdminSessionRotateTokenExpired,
		AdminSessionRotateTokenInvalidState,
		AdminSessionRotateInvalid,
		AdminSessionRotateConflict,
	} {
		t.Run(status, func(t *testing.T) {
			queryer := &adminSessionQueryerStub{row: adminSessionRowFunc(func(dest ...any) error {
				*dest[0].(*string) = status
				*dest[1].(*string) = ""
				*dest[2].(*string) = ""
				*dest[3].(*string) = ""
				*dest[4].(*string) = ""
				*dest[5].(*time.Time) = time.Unix(0, 0)
				return nil
			})}
			store, err := newPostgresAdminSessionStore(queryer)
			if err != nil {
				t.Fatal(err)
			}
			result, err := store.RotateRefreshByHash(
				context.Background(),
				validHashOnlyRefreshInput(),
			)
			if err != nil {
				t.Fatalf("rejection failed protocol validation: %v", err)
			}
			if result.Status != status ||
				result.UserID != "" ||
				result.SessionID != "" ||
				result.FamilyID != "" ||
				result.RefreshTokenID != "" ||
				!result.RefreshExpiresAt.IsZero() {
				t.Fatalf("rejection disclosed identity: %#v", result)
			}
		})
	}
}

func TestPostgresAdminSessionStoreRevokesByHashWithoutCallerIdentity(t *testing.T) {
	queryer := &adminSessionQueryerStub{
		row: adminSessionRowFunc(func(dest ...any) error {
			*dest[0].(*string) = AdminSessionRevokeRevoked
			return nil
		}),
	}
	store, err := newPostgresAdminSessionStore(queryer)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), struct{}{}, "logout-request")
	input := validHashOnlyLogoutInput()

	result, err := store.RevokeByRefreshHash(ctx, input)
	if err != nil {
		t.Fatalf("revoke by hash: %v", err)
	}
	if result.Status != AdminSessionRevokeRevoked ||
		queryer.callCount != 1 ||
		queryer.ctx != ctx ||
		len(queryer.args) != 3 ||
		!strings.Contains(
			queryer.sql,
			"auth.revoke_admin_session_by_refresh_hash",
		) {
		t.Fatalf(
			"unexpected result/query: %#v calls=%d args=%#v sql=%q",
			result,
			queryer.callCount,
			queryer.args,
			queryer.sql,
		)
	}
	if queryer.args[1] != "2001:db8::31" {
		t.Fatalf("request IP argument = %#v", queryer.args[1])
	}
	for _, argument := range queryer.args {
		if argument == testAdminUserID ||
			argument == testAdminSessionID ||
			argument == testAdminFamilyID {
			t.Fatal("hash-only logout leaked caller identity into query")
		}
	}
}

func TestPostgresAdminSessionStoreHashOnlyLogoutStatusProtocol(t *testing.T) {
	knownStatuses := []string{
		AdminSessionRevokeRevoked,
		AdminSessionRevokeAlreadyRevoked,
		AdminSessionRevokeAlreadyCompromised,
		AdminSessionRevokeExpired,
		AdminSessionRevokeUserInactiveRevoked,
		AdminSessionRevokeTokenNotFound,
		AdminSessionRevokeInvalid,
		AdminSessionRevokeTokenInvalidState,
		AdminSessionRevokeNotFound,
		AdminSessionRevokeScopeMismatch,
	}
	for _, status := range knownStatuses {
		t.Run(status, func(t *testing.T) {
			store, err := newPostgresAdminSessionStore(
				&adminSessionQueryerStub{
					row: adminSessionRowFunc(func(dest ...any) error {
						*dest[0].(*string) = status
						return nil
					}),
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			result, err := store.RevokeByRefreshHash(
				context.Background(),
				validHashOnlyLogoutInput(),
			)
			if err != nil || result.Status != status {
				t.Fatalf("result, error = %#v, %v", result, err)
			}
		})
	}

	for _, status := range []string{"", "UNKNOWN", AdminSessionRotateRotated} {
		t.Run("reject_"+status, func(t *testing.T) {
			store, err := newPostgresAdminSessionStore(
				&adminSessionQueryerStub{
					row: adminSessionRowFunc(func(dest ...any) error {
						*dest[0].(*string) = status
						return nil
					}),
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.RevokeByRefreshHash(
				context.Background(),
				validHashOnlyLogoutInput(),
			); !errors.Is(err, ErrAdminSessionStoreUnavailable) {
				t.Fatalf("status %q error = %v", status, err)
			}
		})
	}
}

func TestPostgresAdminSessionStoreHashOnlyLogoutRejectsInvalidInputBeforeQuery(
	t *testing.T,
) {
	tests := []struct {
		name   string
		mutate func(*RevokeAdminSessionByRefreshHashInput)
	}{
		{
			name: "zero presented hash",
			mutate: func(input *RevokeAdminSessionByRefreshHashInput) {
				input.PresentedTokenHash = [32]byte{}
			},
		},
		{
			name: "invalid IP",
			mutate: func(input *RevokeAdminSessionByRefreshHashInput) {
				input.RequestIP = netip.Addr{}
			},
		},
		{
			name: "zoned IP",
			mutate: func(input *RevokeAdminSessionByRefreshHashInput) {
				input.RequestIP = netip.MustParseAddr("fe80::1%eth0")
			},
		},
		{
			name: "zero user agent hash",
			mutate: func(input *RevokeAdminSessionByRefreshHashInput) {
				input.UserAgentHash = [32]byte{}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &adminSessionQueryerStub{
				row: adminSessionRowFunc(func(...any) error {
					t.Fatal("invalid logout reached database")
					return nil
				}),
			}
			store, err := newPostgresAdminSessionStore(queryer)
			if err != nil {
				t.Fatal(err)
			}
			input := validHashOnlyLogoutInput()
			test.mutate(&input)
			if _, err := store.RevokeByRefreshHash(
				context.Background(),
				input,
			); !errors.Is(err, ErrInvalidAdminSessionCommand) {
				t.Fatalf("error = %v", err)
			}
			if queryer.callCount != 0 {
				t.Fatalf("database calls = %d", queryer.callCount)
			}
		})
	}
}

func TestPostgresAdminSessionStoreHashOnlyLogoutMapsDatabaseFailure(t *testing.T) {
	store, err := newPostgresAdminSessionStore(
		&adminSessionQueryerStub{
			row: adminSessionRowFunc(func(...any) error {
				return errors.New("database unavailable")
			}),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeByRefreshHash(
		context.Background(),
		validHashOnlyLogoutInput(),
	); !errors.Is(err, ErrAdminSessionStoreUnavailable) {
		t.Fatalf("error = %v", err)
	}
}

func TestPostgresAdminSessionStoreRejectsHashOnlyRefreshProtocolConfusion(
	t *testing.T,
) {
	tests := []struct {
		name string
		row  pgx.Row
	}{
		{
			name: "rotated without user",
			row: adminSessionRowFunc(func(dest ...any) error {
				*dest[0].(*string) = AdminSessionRotateRotated
				*dest[2].(*string) = testAdminSessionID
				*dest[3].(*string) = testAdminFamilyID
				*dest[4].(*string) = testAdminRefreshID2
				*dest[5].(*time.Time) = validHashOnlyRefreshInput().NewRefreshExpiresAt
				for index := 7; index <= 10; index++ {
					*dest[index].(*bool) = true
				}
				return nil
			}),
		},
		{
			name: "rejection carries session",
			row: adminSessionRowFunc(func(dest ...any) error {
				*dest[0].(*string) = AdminSessionRotateTokenExpired
				*dest[2].(*string) = testAdminSessionID
				*dest[7].(*bool) = true
				return nil
			}),
		},
		{
			name: "expiry exceeds request",
			row: adminSessionRowFunc(func(dest ...any) error {
				input := validHashOnlyRefreshInput()
				*dest[0].(*string) = AdminSessionRotateRotated
				*dest[1].(*string) = testAdminUserID
				*dest[2].(*string) = testAdminSessionID
				*dest[3].(*string) = testAdminFamilyID
				*dest[4].(*string) = testAdminRefreshID2
				*dest[5].(*time.Time) = input.NewRefreshExpiresAt.Add(time.Second)
				for index := 6; index <= 10; index++ {
					*dest[index].(*bool) = true
				}
				return nil
			}),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, err := newPostgresAdminSessionStore(
				&adminSessionQueryerStub{row: test.row},
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.RotateRefreshByHash(
				context.Background(),
				validHashOnlyRefreshInput(),
			); !errors.Is(err, ErrAdminSessionStoreUnavailable) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestPostgresAdminSessionStoreValidateActiveUsesNarrowCredentialBoundResult(
	t *testing.T,
) {
	now := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	queryer := &adminSessionQueryerStub{row: adminSessionRowFunc(func(dest ...any) error {
		*dest[0].(*string) = testAdminUserID
		*dest[1].(*string) = testAdminSessionID
		*dest[2].(*string) = testAdminFamilyID
		*dest[3].(*time.Time) = now
		*dest[4].(*time.Time) = now.Add(time.Hour)
		*dest[5].(*int64) = 7
		return nil
	})}
	store, err := newPostgresAdminSessionStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	session, err := store.ValidateActive(
		context.Background(),
		testAdminUserID,
		testAdminSessionID,
	)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if session.FamilyID != testAdminFamilyID ||
		!session.MFASatisfiedAt.Equal(now) ||
		session.CredentialVersion != 7 {
		t.Fatalf("unexpected session: %#v", session)
	}
	if queryer.callCount != 1 ||
		len(queryer.args) != 2 ||
		queryer.args[0] != testAdminUserID ||
		queryer.args[1] != testAdminSessionID ||
		!strings.Contains(
			queryer.sql,
			"auth.validate_admin_access_session",
		) {
		t.Fatalf("unexpected access validation query: %#v", queryer)
	}
}

func TestPostgresAdminSessionStoreValidateActiveRejectsMissingOrInvalidProtocol(
	t *testing.T,
) {
	testCases := []struct {
		name string
		row  pgx.Row
	}{
		{
			name: "not found",
			row:  adminSessionRowFunc(func(...any) error { return pgx.ErrNoRows }),
		},
		{
			name: "zero credential version",
			row: adminSessionRowFunc(func(dest ...any) error {
				*dest[0].(*string) = testAdminUserID
				*dest[1].(*string) = testAdminSessionID
				*dest[2].(*string) = testAdminFamilyID
				*dest[3].(*time.Time) = time.Now()
				*dest[4].(*time.Time) = time.Now().Add(time.Hour)
				*dest[5].(*int64) = 0
				return nil
			}),
		},
		{
			name: "identity mismatch",
			row: adminSessionRowFunc(func(dest ...any) error {
				now := time.Now()
				*dest[0].(*string) = testAdminSessionID
				*dest[1].(*string) = testAdminSessionID
				*dest[2].(*string) = testAdminFamilyID
				*dest[3].(*time.Time) = now
				*dest[4].(*time.Time) = now.Add(time.Hour)
				*dest[5].(*int64) = 1
				return nil
			}),
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			store, err := newPostgresAdminSessionStore(
				&adminSessionQueryerStub{row: testCase.row},
			)
			if err != nil {
				t.Fatalf("new store: %v", err)
			}
			if _, err := store.ValidateActive(
				context.Background(),
				testAdminUserID,
				testAdminSessionID,
			); !errors.Is(err, ErrAdminSessionNotActive) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestPostgresAdminSessionStoreMapsCredentialGuardToTerminalRejection(
	t *testing.T,
) {
	queryer := &adminSessionQueryerStub{row: adminSessionRowFunc(
		func(...any) error {
			return &pgconn.PgError{
				Code:           "23514",
				ConstraintName: adminRefreshCredentialConstraint,
			}
		},
	)}
	store, err := newPostgresAdminSessionStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	result, err := store.RotateRefreshByHash(
		context.Background(),
		validHashOnlyRefreshInput(),
	)
	if err != nil {
		t.Fatalf("credential guard returned dependency error: %v", err)
	}
	if result.Status != AdminSessionRotateUserInactive ||
		result.UserID != "" ||
		result.SessionID != "" ||
		result.FamilyID != "" ||
		result.RefreshTokenID != "" ||
		!result.RefreshExpiresAt.IsZero() {
		t.Fatalf("credential guard leaked identity: %#v", result)
	}
}

func TestPostgresAdminSessionStoreDoesNotMisclassifyOtherDatabaseErrors(
	t *testing.T,
) {
	testCases := []struct {
		name       string
		code       string
		constraint string
	}{
		{
			name:       "same SQLSTATE different constraint",
			code:       "23514",
			constraint: "ck_unrelated_constraint",
		},
		{
			name:       "same constraint different SQLSTATE",
			code:       "23505",
			constraint: adminRefreshCredentialConstraint,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			queryer := &adminSessionQueryerStub{row: adminSessionRowFunc(
				func(...any) error {
					return &pgconn.PgError{
						Code:           testCase.code,
						ConstraintName: testCase.constraint,
					}
				},
			)}
			store, err := newPostgresAdminSessionStore(queryer)
			if err != nil {
				t.Fatalf("new store: %v", err)
			}

			result, err := store.RotateRefreshByHash(
				context.Background(),
				validHashOnlyRefreshInput(),
			)
			if !errors.Is(err, ErrAdminSessionStoreUnavailable) {
				t.Fatalf(
					"error = %v; want dependency failure",
					err,
				)
			}
			if result != (AdminRefreshRotation{}) {
				t.Fatalf("database error leaked refresh result: %#v", result)
			}
		})
	}
}

func TestPostgresAdminSessionStoreRejectsInvalidCommandsBeforeQuery(t *testing.T) {
	queryer := &adminSessionQueryerStub{row: adminSessionRowFunc(func(...any) error {
		t.Fatal("query must not run")
		return nil
	})}
	store, err := newPostgresAdminSessionStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	input := validCreateSessionInput()
	input.ChallengeID = ""
	if _, err := store.Create(
		context.Background(),
		input,
	); !errors.Is(err, ErrInvalidAdminSessionCommand) {
		t.Fatalf("create error = %v", err)
	}
	input = validCreateSessionInput()
	input.MFASatisfiedAt = time.Time{}
	if _, err := store.Create(
		context.Background(),
		input,
	); !errors.Is(err, ErrInvalidAdminSessionCommand) {
		t.Fatalf("create error = %v", err)
	}
	input = validCreateSessionInput()
	input.RefreshTokenHash = [32]byte{}
	if _, err := store.Create(
		context.Background(),
		input,
	); !errors.Is(err, ErrInvalidAdminSessionCommand) {
		t.Fatalf("zero refresh hash error = %v", err)
	}
	hashOnlyInput := validHashOnlyRefreshInput()
	hashOnlyInput.PresentedTokenHash = [32]byte{}
	if _, err := store.RotateRefreshByHash(
		context.Background(),
		hashOnlyInput,
	); !errors.Is(err, ErrInvalidAdminSessionCommand) {
		t.Fatalf("hash-only refresh error = %v", err)
	}
	if _, err := store.Revoke(context.Background(), RevokeAdminSessionInput{
		UserID:    testAdminUserID,
		SessionID: testAdminSessionID,
		FamilyID:  testAdminFamilyID,
		Reason:    "ATTACKER_CONTROLLED",
		RequestIP: netip.MustParseAddr("192.0.2.31"),
	}); !errors.Is(err, ErrInvalidAdminSessionCommand) {
		t.Fatalf("revoke error = %v", err)
	}
	if queryer.callCount != 0 {
		t.Fatalf("unexpected query count = %d", queryer.callCount)
	}
}
