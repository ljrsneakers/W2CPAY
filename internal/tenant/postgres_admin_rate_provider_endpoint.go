package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读受信来源端点配置 SQL。pricing.rate_provider_endpoints 是**平台级全局配置表**
// ——它没有 merchant_id 列，全站共享——故本语句不施加 merchant 范围谓词（授权由服务
// 层的 setting.read + PlatformAllowed 断言完成，仓储层仍经 validateRepositoryCommand
// 校验 scope.trusted 与执行上下限，保持与其它只读端点同一 fail-closed 纪律）。
//
// 字段白名单严格排除全部内部标识与密材料：id（仅以 ::text 取出用于构造不透明游标，
// 绝不进入响应模型）、provider_id（改以 INNER JOIN 出的公共 provider_code 暴露）均不
// 出现在响应投影中；credential_secret_ref / credential_fingerprint_sha256 /
// tls_spki_sha256 / public_metadata 这些列**根本未授权**给 w2cpay_readonly（列级
// 授权见 migrations/000024:2200-2219），绝不 SELECT。FK provider_id NOT NULL 且
// ON DELETE RESTRICT，故 INNER JOIN 必命中。host / base_path / status_reason_code
// 为可空列，以 COALESCE(...,'') 取出（INTERNAL_FIXED 端点 host / base_path 为 NULL）；
// port 可空，以 COALESCE(...,0) 折叠为整数（HTTPS_JSON 恒 443、INTERNAL_FIXED 为
// NULL → 0）。
//
// keyset 分页按内部 id 升序（uuid_v7 时间单调、唯一）：$1 为 noCursor 布尔
// （首页 true → 放行全部），后续页用 endpoint.id > 游标 id 取更后的行。端点的唯一
// 自然键是复合二元组 (provider_id, endpoint_code)——provider_id 为内部 UUID 不应暴露，
// 且 endpoint_code 仅在单 provider 内唯一、跨 provider 不唯一，故改用内部 id 单列
// keyset（照 rate_pair / chain_asset 端点同一实践，id 仅活在不透明游标内、绝不作响应
// 字段）。
//
// w2cpay_readonly 池对 pricing.rate_provider_endpoints 为列级 SELECT（白名单列见
// 000024:2200-2219，不含任一密列）、对 pricing.rate_providers 为列级 SELECT（含
// provider_code，见 000024:2185-2198）；本端点只走 readonly 池。
const (
	rateProviderEndpointReadColumns = `
		provider.provider_code,
		endpoint.endpoint_code,
		endpoint.endpoint_kind,
		COALESCE(endpoint.host, ''),
		COALESCE(endpoint.port, 0),
		COALESCE(endpoint.base_path, ''),
		endpoint.auth_scheme,
		endpoint.connect_timeout_ms,
		endpoint.request_timeout_ms,
		endpoint.max_response_bytes,
		endpoint.max_redirects,
		endpoint.status,
		COALESCE(endpoint.status_reason_code, ''),
		endpoint.config_version,
		endpoint.created_at,
		endpoint.updated_at,
		endpoint.status_changed_at,
		endpoint.id::text`

	listRateProviderEndpointsSQL = `
		SELECT` + rateProviderEndpointReadColumns + `
		FROM pricing.rate_provider_endpoints AS endpoint
		JOIN pricing.rate_providers AS provider
		  ON provider.id = endpoint.provider_id
		WHERE ($1::boolean OR endpoint.id > $2::uuid)
		ORDER BY endpoint.id
		LIMIT $3`
)

// rateProviderEndpointCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID 只是为了
// 保证参数强制转换在任何执行计划下都不会报错。
const rateProviderEndpointCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresRateProviderEndpointRepository 只读取公共受信来源端点配置元数据。
type PostgresRateProviderEndpointRepository struct {
	queryer postgresQueryer
}

func NewPostgresRateProviderEndpointRepository(
	pool *pgxpool.Pool,
) (*PostgresRateProviderEndpointRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRateProviderEndpointRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRateProviderEndpointRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresRateProviderEndpointRepository(
	queryer postgresQueryer,
) (*PostgresRateProviderEndpointRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRateProviderEndpointRepository{queryer: queryer}, nil
}

func (repository *PostgresRateProviderEndpointRepository) ListRateProviderEndpoints(
	ctx context.Context,
	scope AuthorizationScope,
	cursor rateProviderEndpointCursor,
	fetchLimit int,
) ([]rateProviderEndpointRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present || validCanonicalUUID(cursor.id)
	if err := validateRepositoryCommand(
		ctx,
		scope,
		cursorInputsValid,
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterID := rateProviderEndpointCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listRateProviderEndpointsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]rateProviderEndpointRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry RateProviderEndpoint
			id    string
		)
		if err := rows.Scan(
			&entry.ProviderCode,
			&entry.EndpointCode,
			&entry.EndpointKind,
			&entry.Host,
			&entry.Port,
			&entry.BasePath,
			&entry.AuthScheme,
			&entry.ConnectTimeoutMs,
			&entry.RequestTimeoutMs,
			&entry.MaxResponseBytes,
			&entry.MaxRedirects,
			&entry.Status,
			&entry.StatusReasonCode,
			&entry.ConfigVersion,
			&entry.CreatedAt,
			&entry.UpdatedAt,
			&entry.StatusChangedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validRateProviderEndpoint(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, rateProviderEndpointRow{
			entry:  entry,
			cursor: encodeRateProviderEndpointCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ RateProviderEndpointRepository = (*PostgresRateProviderEndpointRepository)(nil)
