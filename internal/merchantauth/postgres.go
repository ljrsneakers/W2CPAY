package merchantauth

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"reflect"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
)

const lookupCredentialSQL = `
	SELECT
		result.result_found,
		result.result_eligible,
		result.result_api_key_id::text,
		result.result_merchant_id::text,
		result.result_store_id::text,
		result.result_api_key_version,
		result.result_merchant_version,
		result.result_store_version,
		result.result_key_id,
		result.result_permissions,
		result.result_secret_envelope_version,
		result.result_secret_key_version,
		result.result_secret_ciphertext,
		result.result_secret_nonce
	FROM merchant.load_api_hmac_credential(
		$1::varchar,
		$2::inet,
		$3::bigint
	) AS result
`

const consumeNonceSQL = `
	SELECT
		result.result_status,
		result.result_created_at,
		result.result_expires_at
	FROM auth.consume_api_hmac_nonce(
		$1::uuid,
		$2::uuid,
		$3::uuid,
		$4::bigint,
		$5::bigint,
		$6::bigint,
		$7::varchar,
		$8::inet,
		$9::bigint,
		$10::varchar,
		$11::bytea
	) AS result
`

type PostgresQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type PostgresRepository struct {
	queryer PostgresQueryer
}

func NewPostgresRepository(
	queryer PostgresQueryer,
) (*PostgresRepository, error) {
	if isNilPostgresDependency(queryer) {
		return nil, ErrInvalidConfiguration
	}
	return &PostgresRepository{queryer: queryer}, nil
}

func (repository *PostgresRepository) LookupCredential(
	ctx context.Context,
	command LookupCommand,
) (CredentialCandidate, error) {
	if repository == nil ||
		isNilPostgresDependency(repository.queryer) ||
		ctx == nil ||
		ctx.Err() != nil ||
		!validPublicKeyID(command.KeyID) ||
		!validClientIP(command.ClientIP) ||
		command.RequestTimestamp < 1 {
		return CredentialCandidate{}, ErrInvalidRepositoryResult
	}

	var (
		found            bool
		eligible         bool
		apiKeyID         sql.NullString
		merchantID       sql.NullString
		storeID          sql.NullString
		apiKeyVersion    sql.NullInt64
		merchantVersion  sql.NullInt64
		storeVersion     sql.NullInt64
		keyID            sql.NullString
		permissions      []string
		envelopeVersion  sql.NullInt64
		keyVersion       sql.NullInt64
		secretCiphertext []byte
		secretNonce      []byte
	)
	err := repository.queryer.QueryRow(
		ctx,
		lookupCredentialSQL,
		command.KeyID,
		command.ClientIP.Unmap().String(),
		command.RequestTimestamp,
	).Scan(
		&found,
		&eligible,
		&apiKeyID,
		&merchantID,
		&storeID,
		&apiKeyVersion,
		&merchantVersion,
		&storeVersion,
		&keyID,
		&permissions,
		&envelopeVersion,
		&keyVersion,
		&secretCiphertext,
		&secretNonce,
	)
	if err != nil {
		return CredentialCandidate{}, fmt.Errorf(
			"%w: lookup credential: %v",
			ErrAuthDependencyUnavailable,
			err,
		)
	}

	if !found || !eligible {
		if eligible ||
			apiKeyID.Valid ||
			merchantID.Valid ||
			storeID.Valid ||
			apiKeyVersion.Valid ||
			merchantVersion.Valid ||
			storeVersion.Valid ||
			keyID.Valid ||
			permissions != nil ||
			envelopeVersion.Valid ||
			keyVersion.Valid ||
			secretCiphertext != nil ||
			secretNonce != nil {
			wipeBytes(secretCiphertext)
			wipeBytes(secretNonce)
			return CredentialCandidate{}, ErrInvalidRepositoryResult
		}
		return CredentialCandidate{
			Found:    found,
			Eligible: false,
		}, nil
	}

	if !apiKeyID.Valid ||
		!merchantID.Valid ||
		!storeID.Valid ||
		!apiKeyVersion.Valid ||
		!merchantVersion.Valid ||
		!storeVersion.Valid ||
		!keyID.Valid ||
		permissions == nil ||
		!envelopeVersion.Valid ||
		!keyVersion.Valid ||
		secretCiphertext == nil ||
		secretNonce == nil ||
		envelopeVersion.Int64 < 1 ||
		envelopeVersion.Int64 > int64(^uint32(0)>>1) ||
		keyVersion.Int64 < 1 ||
		keyVersion.Int64 > int64(^uint32(0)>>1) {
		wipeBytes(secretCiphertext)
		wipeBytes(secretNonce)
		return CredentialCandidate{}, ErrInvalidRepositoryResult
	}

	candidate := CredentialCandidate{
		Found:           true,
		Eligible:        true,
		APIKeyID:        apiKeyID.String,
		MerchantID:      merchantID.String,
		StoreID:         storeID.String,
		APIKeyVersion:   apiKeyVersion.Int64,
		MerchantVersion: merchantVersion.Int64,
		StoreVersion:    storeVersion.Int64,
		KeyID:           keyID.String,
		Permissions:     append([]string(nil), permissions...),
		Envelope: apikey.SecretEnvelope{
			Ciphertext: append([]byte(nil), secretCiphertext...),
			Nonce:      append([]byte(nil), secretNonce...),
			EnvelopeVersion: int32(
				envelopeVersion.Int64,
			),
			KeyVersion: int32(keyVersion.Int64),
		},
	}
	wipeBytes(secretCiphertext)
	wipeBytes(secretNonce)
	return candidate, nil
}

func (repository *PostgresRepository) ConsumeNonce(
	ctx context.Context,
	command ConsumeNonceCommand,
) (ConsumeNonceResult, error) {
	if repository == nil ||
		isNilPostgresDependency(repository.queryer) ||
		ctx == nil ||
		ctx.Err() != nil ||
		command.APIKeyID == "" ||
		command.MerchantID == "" ||
		command.StoreID == "" ||
		command.APIKeyVersion < 1 ||
		command.MerchantVersion < 1 ||
		command.StoreVersion < 1 ||
		!validPublicKeyID(command.KeyID) ||
		!validClientIP(command.ClientIP) ||
		command.RequestTimestamp < 1 ||
		!validPermission(command.RequiredPermission) ||
		allZero(command.NonceHash[:]) {
		return ConsumeNonceResult{}, ErrInvalidRepositoryResult
	}

	var (
		status    string
		createdAt sql.NullTime
		expiresAt sql.NullTime
	)
	err := repository.queryer.QueryRow(
		ctx,
		consumeNonceSQL,
		command.APIKeyID,
		command.MerchantID,
		command.StoreID,
		command.APIKeyVersion,
		command.MerchantVersion,
		command.StoreVersion,
		command.KeyID,
		command.ClientIP.Unmap().String(),
		command.RequestTimestamp,
		command.RequiredPermission,
		command.NonceHash[:],
	).Scan(
		&status,
		&createdAt,
		&expiresAt,
	)
	if err != nil {
		return ConsumeNonceResult{}, fmt.Errorf(
			"%w: consume nonce: %v",
			ErrAuthDependencyUnavailable,
			err,
		)
	}

	result := ConsumeNonceResult{Status: ConsumeNonceStatus(status)}
	if createdAt.Valid {
		result.CreatedAt = createdAt.Time
	}
	if expiresAt.Valid {
		result.ExpiresAt = expiresAt.Time
	}
	if !validConsumeNonceResult(result) {
		return ConsumeNonceResult{}, ErrInvalidRepositoryResult
	}
	return result, nil
}

func validClientIP(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsValid() &&
		!address.IsUnspecified() &&
		address.Zone() == ""
}

func allZero(value []byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined == 0
}

func isNilPostgresDependency(value any) bool {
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

var _ CredentialRepository = (*PostgresRepository)(nil)
