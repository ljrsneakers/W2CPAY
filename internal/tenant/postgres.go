package tenant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxPostgresMetadataJSONBytes = 64 << 10

	listMerchantsSQL = `
		SELECT
			m.merchant_no,
			m.name,
			m.status,
			m.version,
			m.timezone,
			c.code,
			c.kind,
			m.default_markup_bps,
			m.created_at,
			m.updated_at
		FROM merchant.merchants AS m
		JOIN pricing.currencies AS c
		  ON c.id = m.default_pricing_currency_id
		WHERE ($1::boolean OR m.id = ANY(($2::text[])::uuid[]))
		  AND ($3::text = '' OR m.merchant_no > $3::text)
		ORDER BY m.merchant_no
		LIMIT $4`

	getMerchantSQL = `
		SELECT
			m.merchant_no,
			m.name,
			m.status,
			m.version,
			m.timezone,
			c.code,
			c.kind,
			m.default_markup_bps,
			m.created_at,
			m.updated_at
		FROM merchant.merchants AS m
		JOIN pricing.currencies AS c
		  ON c.id = m.default_pricing_currency_id
		WHERE m.merchant_no = $3::text
		  AND ($1::boolean OR m.id = ANY(($2::text[])::uuid[]))`

	listStoresSQL = `
		WITH authorized_merchant AS (
			SELECT m.id, m.merchant_no
			FROM merchant.merchants AS m
			WHERE m.merchant_no = $3::text
			  AND ($1::boolean OR m.id = ANY(($2::text[])::uuid[]))
		),
		bounded AS (
			SELECT jsonb_build_object(
				'merchant_no', am.merchant_no,
				'store_no', s.store_no,
				'name', s.name,
				'domain', s.domain,
				'status', s.status,
				'version', s.version,
				'success_url', COALESCE(s.success_url, ''),
				'cancel_url', COALESCE(s.cancel_url, ''),
				'logo_url', COALESCE(s.logo_url, ''),
				'default_pricing_currency', jsonb_build_object(
					'code', c.code,
					'kind', c.kind
				),
				'matching_mode', s.matching_mode,
				'invoice_ttl_seconds', s.invoice_ttl_seconds,
				'late_payment_window_seconds', s.late_payment_window_seconds,
				'markup_bps', s.markup_bps,
				'created_at', s.created_at,
				'updated_at', s.updated_at
			) AS item
			FROM authorized_merchant AS am
			JOIN merchant.stores AS s
			  ON s.merchant_id = am.id
			JOIN pricing.currencies AS c
			  ON c.id = s.default_pricing_currency_id
			WHERE ($4::text = '' OR s.store_no > $4::text)
			ORDER BY s.store_no
			LIMIT $5
		)
		SELECT am.merchant_no, bounded.item
		FROM authorized_merchant AS am
		LEFT JOIN bounded ON TRUE
		ORDER BY bounded.item->>'store_no' NULLS LAST`

	getStoreSQL = `
		SELECT
			m.merchant_no,
			s.store_no,
			s.name,
			s.domain,
			s.status,
			s.version,
			COALESCE(s.success_url, ''),
			COALESCE(s.cancel_url, ''),
			COALESCE(s.logo_url, ''),
			c.code,
			c.kind,
			s.matching_mode,
			s.invoice_ttl_seconds,
			s.late_payment_window_seconds,
			s.markup_bps,
			s.created_at,
			s.updated_at
		FROM merchant.merchants AS m
		JOIN merchant.stores AS s
		  ON s.merchant_id = m.id
		JOIN pricing.currencies AS c
		  ON c.id = s.default_pricing_currency_id
		WHERE m.merchant_no = $3::text
		  AND s.store_no = $4::text
		  AND ($1::boolean OR m.id = ANY(($2::text[])::uuid[]))`

	listAPIKeysSQL = `
		WITH authorized_store AS (
			SELECT
				m.id AS merchant_id,
				m.merchant_no,
				s.id AS store_id,
				s.store_no
			FROM merchant.merchants AS m
			JOIN merchant.stores AS s
			  ON s.merchant_id = m.id
			WHERE m.merchant_no = $3::text
			  AND s.store_no = $4::text
			  AND ($1::boolean OR m.id = ANY(($2::text[])::uuid[]))
		),
		bounded AS (
			SELECT jsonb_build_object(
				'merchant_no', authorized_store.merchant_no,
				'store_no', authorized_store.store_no,
				'key_id', api_key.key_id,
				'secret_fingerprint', api_key.secret_fingerprint,
				'permissions', to_jsonb(api_key.permissions),
				'allowed_ips', to_jsonb(api_key.allowed_ips::text[]),
				'status', api_key.status,
				'version', api_key.version,
				'expires_at', api_key.expires_at,
				'last_used_at', api_key.last_used_at,
				'revoked_at', api_key.revoked_at,
				'created_at', api_key.created_at,
				'updated_at', api_key.updated_at
			) AS item
			FROM authorized_store
			JOIN merchant.api_keys AS api_key
			  ON api_key.merchant_id = authorized_store.merchant_id
			 AND api_key.store_id = authorized_store.store_id
			WHERE ($5::text = '' OR api_key.key_id > $5::text)
			ORDER BY api_key.key_id
			LIMIT $6
		)
		SELECT authorized_store.store_no, bounded.item
		FROM authorized_store
		LEFT JOIN bounded ON TRUE
		ORDER BY bounded.item->>'key_id' NULLS LAST`

	getAPIKeySQL = `
		SELECT
			m.merchant_no,
			s.store_no,
			api_key.key_id,
			api_key.secret_fingerprint,
			api_key.permissions,
			api_key.allowed_ips::text[],
			api_key.status,
			api_key.version,
			api_key.expires_at,
			api_key.last_used_at,
			api_key.revoked_at,
			api_key.created_at,
			api_key.updated_at
		FROM merchant.merchants AS m
		JOIN merchant.stores AS s
		  ON s.merchant_id = m.id
		JOIN merchant.api_keys AS api_key
		  ON api_key.merchant_id = m.id
		 AND api_key.store_id = s.id
		WHERE m.merchant_no = $3::text
		  AND s.store_no = $4::text
		  AND api_key.key_id = $5::text
		  AND ($1::boolean OR m.id = ANY(($2::text[])::uuid[]))`
)

type postgresRow interface {
	Scan(dest ...any) error
}

type postgresRows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

type postgresQueryer interface {
	QueryRow(
		ctx context.Context,
		sql string,
		args ...any,
	) postgresRow
	Query(
		ctx context.Context,
		sql string,
		args ...any,
	) (postgresRows, error)
}

type pgxPoolQueryer struct {
	pool *pgxpool.Pool
}

func (queryer pgxPoolQueryer) QueryRow(
	ctx context.Context,
	sql string,
	args ...any,
) postgresRow {
	return queryer.pool.QueryRow(ctx, sql, args...)
}

func (queryer pgxPoolQueryer) Query(
	ctx context.Context,
	sql string,
	args ...any,
) (postgresRows, error) {
	return queryer.pool.Query(ctx, sql, args...)
}

// PostgresRepository reads only public tenant metadata. Every statement
// receives both the Platform flag and exact authorized Merchant UUID array.
type PostgresRepository struct {
	queryer postgresQueryer
}

func NewPostgresRepository(
	pool *pgxpool.Pool,
) (*PostgresRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRepository is the package test seam. Tests can observe SQL and
// arguments without constructing a PostgreSQL pool.
func newPostgresRepository(
	queryer postgresQueryer,
) (*PostgresRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRepository{queryer: queryer}, nil
}

func (repository *PostgresRepository) ListMerchants(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
) ([]Merchant, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		after == "" || validateMerchantNo(after),
		fetchLimit,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		listMerchantsSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		after,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]Merchant, 0, fetchLimit)
	for rows.Next() {
		var item Merchant
		if err := scanMerchant(rows, &item); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validMerchant(item) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

func (repository *PostgresRepository) GetMerchant(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
) (Merchant, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return Merchant{}, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo),
		1,
	); err != nil {
		return Merchant{}, err
	}
	var item Merchant
	err := scanMerchant(
		repository.queryer.QueryRow(
			ctx,
			getMerchantSQL,
			scope.PlatformAllowed,
			copyMerchantIDs(scope.MerchantIDs),
			merchantNo,
		),
		&item,
	)
	if err != nil {
		return Merchant{}, postgresReadError(ctx, err)
	}
	if !validMerchant(item) {
		return Merchant{}, ErrUnavailable
	}
	return item, nil
}

func (repository *PostgresRepository) ListStores(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	after string,
	fetchLimit int,
) ([]Store, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) &&
			(after == "" || validateStoreNo(after)),
		fetchLimit,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		listStoresSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		after,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	foundParent := false
	items := make([]Store, 0, fetchLimit)
	for rows.Next() {
		var (
			parentNo string
			encoded  []byte
		)
		if err := rows.Scan(&parentNo, &encoded); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		foundParent = true
		if len(encoded) == 0 {
			continue
		}
		var item Store
		if err := decodeMetadataJSON(encoded, &item); err != nil ||
			item.MerchantNo != parentNo ||
			!validStore(item) {
			return nil, ErrUnavailable
		}
		items = append(items, cloneStore(item))
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	if !foundParent {
		return nil, ErrNotFound
	}
	return items, nil
}

func (repository *PostgresRepository) GetStore(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	storeNo string,
) (Store, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return Store{}, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) && validateStoreNo(storeNo),
		1,
	); err != nil {
		return Store{}, err
	}
	var item Store
	err := repository.queryer.QueryRow(
		ctx,
		getStoreSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		storeNo,
	).Scan(
		&item.MerchantNo,
		&item.StoreNo,
		&item.Name,
		&item.Domain,
		&item.Status,
		&item.Version,
		&item.SuccessURL,
		&item.CancelURL,
		&item.LogoURL,
		&item.DefaultPricingCurrency.Code,
		&item.DefaultPricingCurrency.Kind,
		&item.MatchingMode,
		&item.InvoiceTTLSeconds,
		&item.LatePaymentWindowSecs,
		&item.MarkupBPS,
		&item.CreatedAt,
		&item.UpdatedAt,
	)
	if err != nil {
		return Store{}, postgresReadError(ctx, err)
	}
	if !validStore(item) {
		return Store{}, ErrUnavailable
	}
	return cloneStore(item), nil
}

func (repository *PostgresRepository) ListAPIKeys(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	storeNo string,
	after string,
	fetchLimit int,
) ([]APIKeyMetadata, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) &&
			validateStoreNo(storeNo) &&
			(after == "" || validateKeyID(after)),
		fetchLimit,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		listAPIKeysSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		storeNo,
		after,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	foundParent := false
	items := make([]APIKeyMetadata, 0, fetchLimit)
	for rows.Next() {
		var (
			parentNo string
			encoded  []byte
		)
		if err := rows.Scan(&parentNo, &encoded); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		foundParent = true
		if len(encoded) == 0 {
			continue
		}
		var item APIKeyMetadata
		if err := decodeMetadataJSON(encoded, &item); err != nil ||
			item.StoreNo != parentNo ||
			!validAPIKeyMetadata(item) {
			return nil, ErrUnavailable
		}
		items = append(items, cloneAPIKey(item))
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	if !foundParent {
		return nil, ErrNotFound
	}
	return items, nil
}

func (repository *PostgresRepository) GetAPIKey(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	storeNo string,
	keyID string,
) (APIKeyMetadata, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return APIKeyMetadata{}, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) &&
			validateStoreNo(storeNo) &&
			validateKeyID(keyID),
		1,
	); err != nil {
		return APIKeyMetadata{}, err
	}
	var item APIKeyMetadata
	err := repository.queryer.QueryRow(
		ctx,
		getAPIKeySQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		storeNo,
		keyID,
	).Scan(
		&item.MerchantNo,
		&item.StoreNo,
		&item.KeyID,
		&item.SecretFingerprint,
		&item.Permissions,
		&item.AllowedIPs,
		&item.Status,
		&item.Version,
		&item.ExpiresAt,
		&item.LastUsedAt,
		&item.RevokedAt,
		&item.CreatedAt,
		&item.UpdatedAt,
	)
	if err != nil {
		return APIKeyMetadata{}, postgresReadError(ctx, err)
	}
	if !validAPIKeyMetadata(item) {
		return APIKeyMetadata{}, ErrUnavailable
	}
	return cloneAPIKey(item), nil
}

func scanMerchant(scanner postgresRow, item *Merchant) error {
	return scanner.Scan(
		&item.MerchantNo,
		&item.Name,
		&item.Status,
		&item.Version,
		&item.Timezone,
		&item.DefaultPricingCurrency.Code,
		&item.DefaultPricingCurrency.Kind,
		&item.DefaultMarkupBPS,
		&item.CreatedAt,
		&item.UpdatedAt,
	)
}

func validateRepositoryCommand(
	ctx context.Context,
	scope AuthorizationScope,
	inputsValid bool,
	fetchLimit int,
) error {
	if ctx == nil || !inputsValid ||
		fetchLimit < 1 || fetchLimit > MaxListLimit+1 {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !scope.trusted ||
		(!scope.PlatformAllowed && len(scope.MerchantIDs) == 0) {
		return ErrForbidden
	}
	for _, merchantID := range scope.MerchantIDs {
		if !validCanonicalUUID(merchantID) {
			return ErrInvalidRequest
		}
	}
	return nil
}

func validCanonicalUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, character := range []byte(value) {
		switch index {
		case 8, 13, 18, 23:
			if character != '-' {
				return false
			}
		default:
			if !(character >= '0' && character <= '9') &&
				!(character >= 'a' && character <= 'f') {
				return false
			}
		}
	}
	return true
}

func copyMerchantIDs(values []string) []string {
	return append([]string(nil), values...)
}

func validCurrency(currency Currency) bool {
	if len(currency.Code) == 0 || len(currency.Code) > 20 {
		return false
	}
	for _, character := range []byte(currency.Code) {
		if !(character >= 'A' && character <= 'Z') &&
			!(character >= '0' && character <= '9') {
			return false
		}
	}
	return currency.Kind == "FIAT" || currency.Kind == "CRYPTO"
}

func decodeMetadataJSON(encoded []byte, target any) error {
	if len(encoded) == 0 ||
		len(encoded) > maxPostgresMetadataJSONBytes ||
		target == nil {
		return errors.New("invalid tenant metadata JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("multiple tenant metadata JSON values")
	}
	return nil
}

func postgresReadError(ctx context.Context, err error) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return fmt.Errorf("%w: PostgreSQL read failed", ErrUnavailable)
	}
}
