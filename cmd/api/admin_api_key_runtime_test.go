package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
)

type adminAPIKeyVersionQueryerStub struct {
	row       pgx.Row
	calls     int
	statement string
}

func (stub *adminAPIKeyVersionQueryerStub) QueryRow(
	_ context.Context,
	statement string,
	_ ...any,
) pgx.Row {
	stub.calls++
	stub.statement = statement
	return stub.row
}

type adminAPIKeyVersionsRowStub struct {
	versions []int32
	err      error
}

func (row adminAPIKeyVersionsRowStub) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != 1 {
		return fmt.Errorf("unexpected destination count %d", len(destinations))
	}
	target, ok := destinations[0].(*[]int32)
	if !ok {
		return errors.New("unexpected destination type")
	}
	*target = append([]int32(nil), row.versions...)
	return nil
}

func TestVerifyAdminAPIKeySecretKeyringCoverage(t *testing.T) {
	keyring, err := apikey.NewSecretKeyring(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0x21}, apikey.SecretEncryptionKeySize),
			3: bytes.Repeat([]byte{0x23}, apikey.SecretEncryptionKeySize),
		},
		3,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keyring.Wipe)
	for name, versions := range map[string][]int32{
		"empty database": nil,
		"active only":    {3},
		"historical":     {1, 3},
	} {
		t.Run(name, func(t *testing.T) {
			queryer := &adminAPIKeyVersionQueryerStub{
				row: adminAPIKeyVersionsRowStub{versions: versions},
			}
			if err := verifyAdminAPIKeySecretKeyringCoverage(
				context.Background(),
				queryer,
				keyring,
			); err != nil {
				t.Fatal(err)
			}
			if queryer.calls != 1 ||
				!strings.Contains(
					queryer.statement,
					"merchant.required_api_key_kek_versions()",
				) {
				t.Fatalf(
					"query calls=%d statement=%q",
					queryer.calls,
					queryer.statement,
				)
			}
		})
	}
}

func TestVerifyAdminAPIKeySecretKeyringCoverageFailsClosed(t *testing.T) {
	keyring, err := apikey.NewSecretKeyring(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0x31}, apikey.SecretEncryptionKeySize),
		},
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keyring.Wipe)
	tests := []struct {
		name    string
		context context.Context
		queryer adminAPIKeyVersionQueryer
		keyring *apikey.SecretKeyring
	}{
		{
			name:    "unknown persisted version",
			context: context.Background(),
			queryer: &adminAPIKeyVersionQueryerStub{
				row: adminAPIKeyVersionsRowStub{versions: []int32{1, 2}},
			},
			keyring: keyring,
		},
		{
			name:    "database failure",
			context: context.Background(),
			queryer: &adminAPIKeyVersionQueryerStub{
				row: adminAPIKeyVersionsRowStub{err: errors.New("unavailable")},
			},
			keyring: keyring,
		},
		{
			name:    "nil queryer",
			context: context.Background(),
			keyring: keyring,
		},
		{
			name:    "nil keyring",
			context: context.Background(),
			queryer: &adminAPIKeyVersionQueryerStub{
				row: adminAPIKeyVersionsRowStub{},
			},
		},
		{
			name: "cancelled context",
			context: func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx
			}(),
			queryer: &adminAPIKeyVersionQueryerStub{
				row: adminAPIKeyVersionsRowStub{},
			},
			keyring: keyring,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := verifyAdminAPIKeySecretKeyringCoverage(
				test.context,
				test.queryer,
				test.keyring,
			)
			if !errors.Is(err, ErrAdminAPIKeyKeyringCoverage) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}
