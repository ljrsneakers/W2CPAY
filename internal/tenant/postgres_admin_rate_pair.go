package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读汇率对配置 SQL。pricing.exchange_rate_pairs 是**平台级全局配置表**——它没有
// merchant_id 列，全站共享——故本语句不施加 merchant 范围谓词（授权由服务层的
// setting.read + PlatformAllowed 断言完成，仓储层仍经 validateRepositoryCommand
// 校验 scope.trusted 与执行上下限，保持与其它只读端点同一 fail-closed 纪律）。
//
// 字段白名单严格排除全部内部标识：id（仅以 ::text 取出用于构造不透明游标，绝不进入
// 响应模型）、pricing_currency_id（改以 INNER JOIN 出的公共 currency.code 暴露）、
// payment_chain_asset_id（改以 INNER JOIN 出的 asset.network / chain_id / asset_code
// 暴露）、updated_by（内部管理员用户 id）均不出现在响应投影中。两个 FK 均 NOT NULL
// 且 ON DELETE RESTRICT，故两处 INNER JOIN 必命中。min_rate / max_rate 以 ::text
// 原样取出以保 numeric(38,18) 精度。
//
// keyset 分页按内部 id 升序（uuid_v7 时间单调、唯一）：$1 为 noCursor 布尔
// （首页 true → 放行全部），后续页用 pair.id > 游标 id 取更后的行。汇率对的唯一
// 自然键是复合二元组 (pricing_currency_id, payment_chain_asset_id)——皆为内部
// UUID、不应暴露，故改用内部 id 单列 keyset（照 chain_asset 端点同一实践，id 仅
// 活在不透明游标内、绝不作响应字段）。
//
// w2cpay_readonly 池保有 pricing.exchange_rate_pairs、pricing.currencies、
// chain.chain_assets 全表 SELECT（000004:112 / 112 / 117）；本端点只走 readonly 池。
const (
	ratePairReadColumns = `
		currency.code,
		asset.network,
		asset.chain_id,
		asset.asset_code,
		pair.direction,
		pair.min_rate::text,
		pair.max_rate::text,
		pair.max_quote_age_seconds,
		pair.min_source_count,
		pair.max_source_deviation_bps,
		pair.max_total_markup_bps,
		pair.quote_commit_margin_seconds,
		pair.status,
		pair.config_version,
		pair.created_at,
		pair.updated_at,
		pair.id::text`

	listRatePairsSQL = `
		SELECT` + ratePairReadColumns + `
		FROM pricing.exchange_rate_pairs AS pair
		JOIN pricing.currencies AS currency
		  ON currency.id = pair.pricing_currency_id
		JOIN chain.chain_assets AS asset
		  ON asset.id = pair.payment_chain_asset_id
		WHERE ($1::boolean OR pair.id > $2::uuid)
		ORDER BY pair.id
		LIMIT $3`
)

// ratePairCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const ratePairCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresRatePairRepository 只读取公共汇率对配置元数据。
type PostgresRatePairRepository struct {
	queryer postgresQueryer
}

func NewPostgresRatePairRepository(
	pool *pgxpool.Pool,
) (*PostgresRatePairRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRatePairRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRatePairRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresRatePairRepository(
	queryer postgresQueryer,
) (*PostgresRatePairRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRatePairRepository{queryer: queryer}, nil
}

func (repository *PostgresRatePairRepository) ListRatePairs(
	ctx context.Context,
	scope AuthorizationScope,
	cursor ratePairCursor,
	fetchLimit int,
) ([]ratePairRow, error) {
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

	afterID := ratePairCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listRatePairsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]ratePairRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry RatePair
			id    string
		)
		if err := rows.Scan(
			&entry.PricingCurrencyCode,
			&entry.PaymentNetwork,
			&entry.PaymentChainID,
			&entry.PaymentAssetCode,
			&entry.Direction,
			&entry.MinRate,
			&entry.MaxRate,
			&entry.MaxQuoteAgeSeconds,
			&entry.MinSourceCount,
			&entry.MaxSourceDeviationBps,
			&entry.MaxTotalMarkupBps,
			&entry.QuoteCommitMarginSeconds,
			&entry.Status,
			&entry.ConfigVersion,
			&entry.CreatedAt,
			&entry.UpdatedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validRatePair(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, ratePairRow{
			entry:  entry,
			cursor: encodeRatePairCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ RatePairRepository = (*PostgresRatePairRepository)(nil)
