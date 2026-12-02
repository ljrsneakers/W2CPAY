package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读"受信来源 × 汇率对"配置 SQL。pricing.rate_provider_pair_configs 是**平台级
// 全局配置表**——它没有 merchant_id 列，全站共享——故本语句不施加 merchant 范围
// 谓词（授权由服务层的 setting.read + PlatformAllowed 断言完成，仓储层仍经
// validateRepositoryCommand 校验 scope.trusted 与执行上下限，保持与其它只读端点同一
// fail-closed 纪律）。
//
// 字段白名单严格排除全部内部标识：id（仅以 ::text 取出用于构造不透明游标，绝不进入
// 响应模型）、provider_id（改以 INNER JOIN 出的公共 provider.provider_code 暴露）、
// provider_endpoint_id（内部端点标识，绝不投影）、rate_pair_id（改以 INNER JOIN 出的
// currency.code 与 asset.network / chain_id / asset_code 暴露）、public_metadata
// （自由 jsonb，为保持传输模型纯标量刻意排除）均不出现在响应投影中。三个 FK（provider
// _id / rate_pair_id 以及 pair 上的 pricing_currency_id / payment_chain_asset_id）均
// NOT NULL 且 ON DELETE RESTRICT，故各处 INNER JOIN 必命中。fixed_rate 可空，以
// COALESCE(::text, '') 归一化为空串以保 numeric(38,18) 精度；status_reason_code 可空，
// 同样 COALESCE 为空串。
//
// keyset 分页按内部 id 升序（uuid_v7 时间单调、唯一）：$1 为 noCursor 布尔
// （首页 true → 放行全部），后续页用 config.id > 游标 id 取更后的行。该配置的自然键
// 是复合元组（provider_id, rate_pair_id）/（rate_pair_id, source_name）——皆含内部
// UUID、不应暴露，故改用内部 id 单列 keyset（照 chain_asset / rate_pair 端点同一实践，
// id 仅活在不透明游标内、绝不作响应字段）。
//
// w2cpay_readonly 池保有 pricing.rate_provider_pair_configs 白名单列
// （000024:2221-2245）、pricing.rate_providers 白名单列（000024:2185-2198，含
// provider_code）、pricing.exchange_rate_pairs / pricing.currencies /
// chain.chain_assets 全表 SELECT（000004:112 / 112 / 117）；本端点只走 readonly 池。
const (
	rateProviderPairReadColumns = `
		provider.provider_code,
		currency.code,
		asset.network,
		asset.chain_id,
		asset.asset_code,
		config.source_name,
		config.poll_interval_seconds,
		config.max_observation_age_seconds,
		config.max_future_skew_seconds,
		config.max_validity_seconds,
		config.failure_threshold,
		config.base_backoff_seconds,
		config.max_backoff_seconds,
		COALESCE(config.fixed_rate::text, ''),
		config.status,
		COALESCE(config.status_reason_code, ''),
		config.config_version,
		config.provider_config_version,
		config.endpoint_config_version,
		config.rate_pair_config_version,
		config.created_at,
		config.updated_at,
		config.status_changed_at,
		config.id::text`

	listRateProviderPairConfigsSQL = `
		SELECT` + rateProviderPairReadColumns + `
		FROM pricing.rate_provider_pair_configs AS config
		JOIN pricing.rate_providers AS provider
		  ON provider.id = config.provider_id
		JOIN pricing.exchange_rate_pairs AS pair
		  ON pair.id = config.rate_pair_id
		JOIN pricing.currencies AS currency
		  ON currency.id = pair.pricing_currency_id
		JOIN chain.chain_assets AS asset
		  ON asset.id = pair.payment_chain_asset_id
		WHERE ($1::boolean OR config.id > $2::uuid)
		ORDER BY config.id
		LIMIT $3`
)

// rateProviderPairCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const rateProviderPairCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresRateProviderPairRepository 只读取公共"受信来源 × 汇率对"配置元数据。
type PostgresRateProviderPairRepository struct {
	queryer postgresQueryer
}

func NewPostgresRateProviderPairRepository(
	pool *pgxpool.Pool,
) (*PostgresRateProviderPairRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRateProviderPairRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRateProviderPairRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresRateProviderPairRepository(
	queryer postgresQueryer,
) (*PostgresRateProviderPairRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRateProviderPairRepository{queryer: queryer}, nil
}

func (repository *PostgresRateProviderPairRepository) ListRateProviderPairConfigs(
	ctx context.Context,
	scope AuthorizationScope,
	cursor rateProviderPairCursor,
	fetchLimit int,
) ([]rateProviderPairRow, error) {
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

	afterID := rateProviderPairCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listRateProviderPairConfigsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]rateProviderPairRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry RateProviderPairConfig
			id    string
		)
		if err := rows.Scan(
			&entry.ProviderCode,
			&entry.PricingCurrencyCode,
			&entry.PaymentNetwork,
			&entry.PaymentChainID,
			&entry.PaymentAssetCode,
			&entry.SourceName,
			&entry.PollIntervalSeconds,
			&entry.MaxObservationAgeSeconds,
			&entry.MaxFutureSkewSeconds,
			&entry.MaxValiditySeconds,
			&entry.FailureThreshold,
			&entry.BaseBackoffSeconds,
			&entry.MaxBackoffSeconds,
			&entry.FixedRate,
			&entry.Status,
			&entry.StatusReasonCode,
			&entry.ConfigVersion,
			&entry.ProviderConfigVersion,
			&entry.EndpointConfigVersion,
			&entry.RatePairConfigVersion,
			&entry.CreatedAt,
			&entry.UpdatedAt,
			&entry.StatusChangedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validRateProviderPairConfig(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, rateProviderPairRow{
			entry:  entry,
			cursor: encodeRateProviderPairCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ RateProviderPairConfigRepository = (*PostgresRateProviderPairRepository)(nil)
