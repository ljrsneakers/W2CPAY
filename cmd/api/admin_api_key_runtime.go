package main

import (
	"context"
	"errors"
	"reflect"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
)

var ErrAdminAPIKeyKeyringCoverage = errors.New(
	"administrator API key secret keyring does not cover persisted envelopes",
)

type adminAPIKeyVersionQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// verifyAdminAPIKeySecretKeyringCoverage is a startup gate. The database
// exposes only distinct, non-secret KEK versions through a narrow function;
// API startup fails before routes are mounted if any persisted envelope would
// be undecryptable by this process.
func verifyAdminAPIKeySecretKeyringCoverage(
	ctx context.Context,
	queryer adminAPIKeyVersionQueryer,
	keyring *apikey.SecretKeyring,
) error {
	if ctx == nil ||
		ctx.Err() != nil ||
		isNilAdminAPIKeyRuntimeDependency(queryer) ||
		keyring == nil {
		return ErrAdminAPIKeyKeyringCoverage
	}
	var versions []int32
	err := queryer.QueryRow(ctx, `
		SELECT merchant.required_api_key_kek_versions()
	`).Scan(&versions)
	if err != nil || ctx.Err() != nil ||
		!keyring.SupportsKeyVersions(versions) {
		return ErrAdminAPIKeyKeyringCoverage
	}
	return nil
}

func isNilAdminAPIKeyRuntimeDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
