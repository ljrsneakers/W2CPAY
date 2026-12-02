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
	testAdminMFAMethodID  = "019fa821-1234-7123-8123-1234567890ab"
	testAdminPreauthToken = "w2c_pa_1_" +
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testAdminClientBindingToken = "w2c_cb_1_" +
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

var (
	testAdminPreauthTokenHash = sha256.Sum256(
		[]byte(testAdminPreauthToken),
	)
	testAdminClientBindingHash = AdminMFAClientBindingHash(
		sha256.Sum256([]byte(testAdminClientBindingToken)),
	)
)

type adminMFAChallengeRowFunc func(dest ...any) error

func (row adminMFAChallengeRowFunc) Scan(dest ...any) error {
	return row(dest...)
}

type adminMFAChallengeQueryerStub struct {
	row       pgx.Row
	query     string
	args      []any
	callCount int
}

func (queryer *adminMFAChallengeQueryerStub) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) pgx.Row {
	queryer.callCount++
	queryer.query = query
	queryer.args = append([]any(nil), args...)
	return queryer.row
}

func TestPostgresAdminMFAChallengeStoreCreateProtocol(t *testing.T) {
	expiresAt := time.Date(2026, 7, 28, 12, 30, 0, 0, time.FixedZone("test", 8*60*60))
	queryer := &adminMFAChallengeQueryerStub{
		row: adminMFAChallengeRowFunc(func(dest ...any) error {
			*dest[0].(*string) = adminMFAChallengeCreateStatusCreated
			*dest[1].(*time.Time) = expiresAt
			*dest[2].(*bool) = true
			return nil
		}),
	}
	store, err := newPostgresAdminMFAChallengeStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	result, err := store.createAdminMFAChallenge(
		context.Background(),
		testAdminUserID,
		7,
		netip.MustParseAddr("::ffff:192.0.2.81"),
		testAdminPreauthTokenHash,
		testAdminClientBindingHash,
		300,
		5,
	)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if result.Status != adminMFAChallengeCreateStatusCreated ||
		!result.ExpiresAt.Equal(expiresAt) ||
		result.ExpiresAt.Location() != time.UTC ||
		queryer.callCount != 1 ||
		len(queryer.args) != 7 ||
		queryer.args[2] != "192.0.2.81" ||
		!bytes.Equal(
			queryer.args[3].([]byte),
			testAdminPreauthTokenHash[:],
		) ||
		!bytes.Equal(
			queryer.args[4].([]byte),
			testAdminClientBindingHash[:],
		) ||
		!strings.Contains(queryer.query, "create_admin_login_mfa_preauth") {
		t.Fatalf("unexpected result=%#v args=%#v", result, queryer.args)
	}
}

func TestPostgresAdminMFAChallengeStoreLoadProtocol(t *testing.T) {
	expiresAt := time.Date(2026, 7, 28, 12, 30, 0, 0, time.UTC)
	ciphertext := make([]byte, MinTOTPSecretSize+mfaSecretTagSize)
	nonce := make([]byte, MFASecretNonceSize)
	queryer := &adminMFAChallengeQueryerStub{
		row: adminMFAChallengeRowFunc(func(dest ...any) error {
			*dest[0].(*string) = adminMFAChallengeLoadStatusReady
			*dest[1].(*string) = testAdminUserID
			*dest[2].(*string) = testAdminMFAMethodID
			*dest[3].(*[]byte) = append([]byte(nil), ciphertext...)
			*dest[4].(*[]byte) = append([]byte(nil), nonce...)
			*dest[5].(*int32) = 4
			*dest[6].(*time.Time) = expiresAt
			*dest[7].(*int) = 1
			*dest[8].(*int) = 5
			*dest[9].(*int64) = 9
			for index := 10; index < 19; index++ {
				*dest[index].(*bool) = true
			}
			return nil
		}),
	}
	store, err := newPostgresAdminMFAChallengeStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	result, err := store.loadAdminMFAChallenge(
		context.Background(),
		testAdminPreauthTokenHash,
		testAdminClientBindingHash,
		netip.MustParseAddr("2001:db8::81"),
	)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if result.Status != adminMFAChallengeLoadStatusReady ||
		result.UserID != testAdminUserID ||
		result.MFAMethodID != testAdminMFAMethodID ||
		result.SecretKeyVersion != 4 ||
		result.CredentialVersion != 9 ||
		!result.HasSecretCiphertext ||
		!result.HasCredentialVersion ||
		queryer.callCount != 1 ||
		len(queryer.args) != 3 ||
		queryer.args[2] != "2001:db8::81" ||
		!strings.Contains(queryer.query, "load_admin_login_mfa_preauth") {
		t.Fatalf("unexpected result=%#v args=%#v", result, queryer.args)
	}
}

func TestPostgresAdminMFAChallengeStoreFailureAndCompleteProtocols(t *testing.T) {
	mfaAt := time.Date(2026, 7, 28, 12, 25, 0, 0, time.UTC)
	rows := []pgx.Row{
		adminMFAChallengeRowFunc(func(dest ...any) error {
			*dest[0].(*string) = adminMFAChallengeFailureStatusRecorded
			*dest[1].(*int) = 2
			*dest[2].(*bool) = true
			return nil
		}),
		adminMFAChallengeRowFunc(func(dest ...any) error {
			*dest[0].(*string) = adminMFALoginCompleteStatusCompleted
			*dest[1].(*string) = testAdminUserID
			*dest[2].(*int64) = 3
			*dest[3].(*string) = testAdminSessionID
			*dest[4].(*string) = testAdminRefreshID
			*dest[5].(*time.Time) = mfaAt
			for index := 6; index < 11; index++ {
				*dest[index].(*bool) = true
			}
			return nil
		}),
	}
	queryer := &sequenceAdminMFAChallengeQueryerStub{rows: rows}
	store, err := newPostgresAdminMFAChallengeStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ip := netip.MustParseAddr("192.0.2.82")

	failure, err := store.recordAdminMFAChallengeFailure(
		context.Background(),
		testAdminPreauthTokenHash,
		testAdminClientBindingHash,
		ip,
	)
	if err != nil || failure.Status != adminMFAChallengeFailureStatusRecorded ||
		failure.AttemptCount != 2 || !failure.HasAttemptCount {
		t.Fatalf("failure result=%#v error=%v", failure, err)
	}
	completed, err := store.completeAdminMFALogin(
		context.Background(),
		testAdminPreauthTokenHash,
		testAdminClientBindingHash,
		5_948_9280,
		ip,
		testAdminMFASessionMaterial(mfaAt),
	)
	if err != nil ||
		completed.Status != adminMFALoginCompleteStatusCompleted ||
		completed.UserID != testAdminUserID ||
		completed.CredentialVersion != 3 ||
		completed.SessionID != testAdminSessionID ||
		completed.RefreshTokenID != testAdminRefreshID ||
		!completed.MFASatisfiedAt.Equal(mfaAt) {
		t.Fatalf("complete result=%#v error=%v", completed, err)
	}
	if queryer.callCount != 2 ||
		!strings.Contains(
			queryer.queries[0],
			"record_admin_login_mfa_preauth_failure",
		) ||
		!strings.Contains(
			queryer.queries[1],
			"complete_admin_login_mfa_preauth",
		) {
		t.Fatalf("unexpected queries: %#v", queryer.queries)
	}
}

func TestPostgresAdminMFAChallengeStoreRejectsInvalidCommandsBeforeQuery(
	t *testing.T,
) {
	queryer := &adminMFAChallengeQueryerStub{
		row: adminMFAChallengeRowFunc(func(...any) error {
			t.Fatal("query must not run")
			return nil
		}),
	}
	store, err := newPostgresAdminMFAChallengeStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	if _, err := store.createAdminMFAChallenge(
		context.Background(),
		testAdminUserID,
		1,
		netip.MustParseAddr("192.0.2.1"),
		testAdminPreauthTokenHash,
		testAdminClientBindingHash,
		59,
		5,
	); !errors.Is(err, ErrInvalidAdminMFAChallengeCommand) {
		t.Fatalf("create error=%v", err)
	}
	if _, err := store.loadAdminMFAChallenge(
		context.Background(),
		testAdminPreauthTokenHash,
		testAdminClientBindingHash,
		netip.Addr{},
	); !errors.Is(err, ErrInvalidAdminMFAChallengeCommand) {
		t.Fatalf("load error=%v", err)
	}
	if _, err := store.completeAdminMFALogin(
		context.Background(),
		testAdminPreauthTokenHash,
		testAdminClientBindingHash,
		-1,
		netip.MustParseAddr("192.0.2.1"),
		testAdminMFASessionMaterial(time.Now().UTC()),
	); !errors.Is(err, ErrInvalidAdminMFAChallengeCommand) {
		t.Fatalf("complete error=%v", err)
	}
	if queryer.callCount != 0 {
		t.Fatalf("unexpected query count=%d", queryer.callCount)
	}
}

func TestPostgresAdminMFAChallengeStorePerformsReservedInvalidLookup(
	t *testing.T,
) {
	queryer := &adminMFAChallengeQueryerStub{
		row: adminMFAChallengeRowFunc(func(dest ...any) error {
			*dest[0].(*string) = "INVALID_INPUT"
			return nil
		}),
	}
	store, err := newPostgresAdminMFAChallengeStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	result, err := store.loadAdminMFAChallenge(
		context.Background(),
		[32]byte{},
		AdminMFAClientBindingHash{},
		netip.MustParseAddr("192.0.2.91"),
	)
	if err != nil ||
		result.Status != "INVALID_INPUT" ||
		queryer.callCount != 1 {
		t.Fatalf("result=%#v calls=%d error=%v", result, queryer.callCount, err)
	}
}

func TestPostgresAdminMFAChallengeStoreFailsClosedOnScanError(t *testing.T) {
	queryer := &adminMFAChallengeQueryerStub{
		row: adminMFAChallengeRowFunc(func(...any) error {
			return errors.New("database detail that must not escape")
		}),
	}
	store, err := newPostgresAdminMFAChallengeStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	_, err = store.loadAdminMFAChallenge(
		context.Background(),
		testAdminPreauthTokenHash,
		testAdminClientBindingHash,
		netip.MustParseAddr("192.0.2.90"),
	)
	if !errors.Is(err, ErrAdminMFAChallengeStoreUnavailable) ||
		strings.Contains(err.Error(), "database detail") {
		t.Fatalf("unexpected error=%v", err)
	}
}

type sequenceAdminMFAChallengeQueryerStub struct {
	rows      []pgx.Row
	queries   []string
	callCount int
}

func testAdminMFASessionMaterial(now time.Time) AdminMFASessionMaterial {
	var refreshHash [32]byte
	var userAgentHash [32]byte
	for index := range refreshHash {
		refreshHash[index] = 0x91
		userAgentHash[index] = 0x92
	}
	return AdminMFASessionMaterial{
		SessionID:        testAdminSessionID,
		FamilyID:         testAdminFamilyID,
		RefreshTokenID:   testAdminRefreshID,
		RefreshTokenHash: refreshHash,
		UserAgentHash:    userAgentHash,
		SessionExpiresAt: now.Add(24 * time.Hour),
		RefreshExpiresAt: now.Add(12 * time.Hour),
	}
}

func (queryer *sequenceAdminMFAChallengeQueryerStub) QueryRow(
	_ context.Context,
	query string,
	_ ...any,
) pgx.Row {
	index := queryer.callCount
	queryer.callCount++
	queryer.queries = append(queryer.queries, query)
	if index >= len(queryer.rows) {
		return adminMFAChallengeRowFunc(func(...any) error {
			return errors.New("unexpected query")
		})
	}
	return queryer.rows[index]
}
