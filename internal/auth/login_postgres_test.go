package auth

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type adminLoginRowFunc func(dest ...any) error

func (row adminLoginRowFunc) Scan(dest ...any) error {
	return row(dest...)
}

type adminLoginQueryerStub struct {
	row       pgx.Row
	query     string
	args      []any
	callCount int
}

func (queryer *adminLoginQueryerStub) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) pgx.Row {
	queryer.callCount++
	queryer.query = query
	queryer.args = append([]any(nil), args...)
	return queryer.row
}

func TestPostgresAdminLoginStoreLookupProtocol(t *testing.T) {
	queryer := &adminLoginQueryerStub{row: adminLoginRowFunc(func(dest ...any) error {
		*dest[0].(*AdminLoginCredentialStatus) = AdminLoginCredentialFound
		*dest[1].(*string) = testAdminUserID
		*dest[2].(*string) = testAdminPasswordHash
		*dest[3].(*bool) = true
		*dest[4].(*int64) = 7
		return nil
	})}
	store, err := newPostgresAdminLoginStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	credential, err := store.LookupAdminLoginCredential(
		context.Background(),
		"admin@example.com",
	)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if credential.Status != AdminLoginCredentialFound ||
		credential.UserID != testAdminUserID ||
		!credential.TwoFactorEnabled ||
		credential.CredentialVersion != 7 ||
		len(queryer.args) != 1 ||
		queryer.args[0] != "admin@example.com" ||
		!strings.Contains(queryer.query, "auth.lookup_admin_login_credential") {
		t.Fatalf("unexpected lookup: %#v, %#v", credential, queryer)
	}
}

func TestPostgresAdminLoginStoreFailureProtocol(t *testing.T) {
	lockTime := time.Date(2026, 7, 28, 10, 15, 0, 0, time.FixedZone("test", 8*60*60))
	queryer := &adminLoginQueryerStub{row: adminLoginRowFunc(func(dest ...any) error {
		*dest[0].(*string) = AdminLoginFailureLocked
		*dest[1].(*int) = 5
		*dest[2].(*bool) = true
		*dest[3].(*time.Time) = lockTime
		return nil
	})}
	store, err := newPostgresAdminLoginStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	result, err := store.RecordAdminLoginFailure(
		context.Background(),
		"admin",
		netip.MustParseAddr("::ffff:192.0.2.20"),
	)
	if err != nil {
		t.Fatalf("record failure: %v", err)
	}
	if result.Status != AdminLoginFailureLocked ||
		result.FailedLoginCount != 5 ||
		result.LockedUntil == nil ||
		!result.LockedUntil.Equal(lockTime) ||
		len(queryer.args) != 2 ||
		queryer.args[1] != "192.0.2.20" {
		t.Fatalf("unexpected result: %#v, args=%#v", result, queryer.args)
	}
}

func TestPostgresAdminLoginStoreSuccessProtocol(t *testing.T) {
	queryer := &adminLoginQueryerStub{row: adminLoginRowFunc(func(dest ...any) error {
		*dest[0].(*string) = AdminLoginSuccessRecorded
		*dest[1].(*string) = testAdminUserID
		return nil
	})}
	store, err := newPostgresAdminLoginStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	result, err := store.RecordAdminLoginSuccess(
		context.Background(),
		testAdminUserID,
		7,
		netip.MustParseAddr("2001:db8::20"),
	)
	if err != nil {
		t.Fatalf("record success: %v", err)
	}
	if result.Status != AdminLoginSuccessRecorded ||
		result.UserID != testAdminUserID ||
		len(queryer.args) != 3 ||
		queryer.args[0] != testAdminUserID {
		t.Fatalf("unexpected result: %#v, args=%#v", result, queryer.args)
	}
}

func TestPostgresAdminLoginStoreRejectsMalformedDatabaseResults(t *testing.T) {
	testCases := []struct {
		name string
		row  pgx.Row
		call func(*PostgresAdminLoginStore) error
	}{
		{
			name: "lookup unknown status",
			row: adminLoginRowFunc(func(dest ...any) error {
				*dest[0].(*AdminLoginCredentialStatus) = "SURPRISE"
				return nil
			}),
			call: func(store *PostgresAdminLoginStore) error {
				_, err := store.LookupAdminLoginCredential(context.Background(), "admin")
				return err
			},
		},
		{
			name: "failure status without count",
			row: adminLoginRowFunc(func(dest ...any) error {
				*dest[0].(*string) = AdminLoginFailureRecorded
				return nil
			}),
			call: func(store *PostgresAdminLoginStore) error {
				_, err := store.RecordAdminLoginFailure(
					context.Background(),
					"admin",
					netip.MustParseAddr("192.0.2.21"),
				)
				return err
			},
		},
		{
			name: "success mismatched user",
			row: adminLoginRowFunc(func(dest ...any) error {
				*dest[0].(*string) = AdminLoginSuccessRecorded
				*dest[1].(*string) = "019fa811-1234-7123-8123-1234567890ac"
				return nil
			}),
			call: func(store *PostgresAdminLoginStore) error {
				_, err := store.RecordAdminLoginSuccess(
					context.Background(),
					testAdminUserID,
					7,
					netip.MustParseAddr("192.0.2.22"),
				)
				return err
			},
		},
		{
			name: "scan error",
			row: adminLoginRowFunc(func(...any) error {
				return errors.New("database down")
			}),
			call: func(store *PostgresAdminLoginStore) error {
				_, err := store.LookupAdminLoginCredential(context.Background(), "admin")
				return err
			},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			store, err := newPostgresAdminLoginStore(
				&adminLoginQueryerStub{row: testCase.row},
			)
			if err != nil {
				t.Fatalf("new store: %v", err)
			}
			if err := testCase.call(store); !errors.Is(err, ErrAdminLoginStoreUnavailable) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestPostgresAdminLoginStoreRejectsInvalidTrustedInputs(t *testing.T) {
	queryer := &adminLoginQueryerStub{row: adminLoginRowFunc(func(...any) error {
		t.Fatal("query must not run")
		return nil
	})}
	store, err := newPostgresAdminLoginStore(queryer)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := store.RecordAdminLoginSuccess(
		context.Background(),
		"not-a-uuid",
		1,
		netip.MustParseAddr("192.0.2.23"),
	); !errors.Is(err, ErrAdminLoginStoreUnavailable) {
		t.Fatalf("invalid UUID error = %v", err)
	}
	if _, err := store.RecordAdminLoginFailure(
		cancelled,
		"admin",
		netip.MustParseAddr("192.0.2.23"),
	); !errors.Is(err, ErrAdminLoginStoreUnavailable) {
		t.Fatalf("cancelled context error = %v", err)
	}
	if _, err := store.RecordAdminLoginFailure(
		context.Background(),
		"admin",
		netip.Addr{},
	); !errors.Is(err, ErrAdminLoginStoreUnavailable) {
		t.Fatalf("invalid IP error = %v", err)
	}
	if queryer.callCount != 0 {
		t.Fatalf("unexpected query count = %d", queryer.callCount)
	}
}
