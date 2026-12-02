package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读全局汇率报价台账 SQL。pricing.exchange_rate_quotes 是**平台级全局观测台账**
// ——它没有 merchant_id 列、全站共享——故本语句不施加 merchant 范围谓词（授权由
// 服务层的 setting.read + PlatformAllowed 断言完成，仓储层仍经
// validateRepositoryCommand 校验 scope.trusted 与执行上下限，保持与其它只读端点
// 同一 fail-closed 纪律）。
//
// 投影采用 jsonb_build_object 白名单（复用 decodeMetadataJSON 的严格解码，与按发票
// 1:1 的 admin_quote_read 同法处理可空 consumed_at → JSON null → *time.Time nil），
// 并额外以第二列 quote.id::text 取出内部 id 供构造不透明游标。字段白名单严格排除
// 全部内部标识与未授权载荷：quote.id（仅入游标、绝不进响应）、pricing_currency_id
// （改以 INNER JOIN 出的公共 currency.code 暴露）、rate_pair_id、
// payment_chain_asset_id（改以 INNER JOIN 出的 asset.network / chain_id / asset_code
// 暴露）均不出现在响应投影中；尤其是 source_rates（jsonb 原始来源汇率载荷）未被
// 授权给 w2cpay_readonly（列级授权见 migrations/000004:136-143），绝不 SELECT /
// 投影。两个 FK（pricing_currency_id / payment_chain_asset_id）均 NOT NULL，故两处
// INNER JOIN 必命中。金额 / 汇率列一律 ::text 输出以原样保留 numeric 精度。
//
// keyset 分页按内部 id **降序**（uuid_v7 时间单调、唯一 → 最新优先）：$1 为
// noCursor 布尔（首页 true → 放行全部并从最新一条起），后续页用 quote.id < 游标 id
// 取更早的行。报价台账天然按时间倒序观测，故这是相对升序引用表模板（rate_pair）
// 唯一且经过论证的分歧（`<` + `DESC`）。报价的公共业务键 quote_no 虽唯一，但台账
// 语义是时间序，故用内部 id 单列 keyset（id 仅活在不透明游标内、绝不作响应字段）。
//
// $4..$10 为可选的服务端过滤谓词，作为附加 AND 子句施加在 keyset 之上、ORDER BY 之前，
// 绝不改变 ORDER BY / LIMIT / 游标语义（LIMIT 仍绑 $3）——每个谓词的"空/NULL"值都命中
// 恒真分支，故零值过滤器与引入过滤前的语句语义逐字等价。四个精确文本过滤
// （pricing_currency_code 经关联 currency.code / payment_network 经关联 asset.network /
// payment_asset_code 经关联 asset.asset_code / source_name 直取 quote.source_name）以
// `$n::text = '' OR col = $n::text` 施加；created_from/created_to 对 quote.created_at
// 施加半开区间 [from, to)；consumed 三态把 quote.consumed_at IS NOT NULL 翻译为布尔判定
// （与响应中 consumed_at 可空语义一致：NULL = 未消费）。
//
// 本端点只走 w2cpay_readonly 池——pricing.exchange_rate_quotes 对 w2cpay_readonly
// 为列级 SELECT（migrations/000004:136-143，仅授权白名单列，不含 source_rates），
// pricing.currencies / chain.chain_assets 为全表 SELECT（000004:112 / 117）。app 池
// （w2cpay_api）无 exchange_rate_quotes 的 SELECT，直连必 42501。
const (
	rateQuoteReadColumns = `
		jsonb_build_object(
			'quote_no', quote.quote_no,
			'pricing_currency_code', currency.code,
			'payment_network', asset.network,
			'payment_chain_id', asset.chain_id,
			'payment_asset_code', asset.asset_code,
			'pair_config_version', quote.pair_config_version,
			'rate', quote.rate::text,
			'source_name', quote.source_name,
			'min_rate_snapshot', quote.min_rate_snapshot::text,
			'max_rate_snapshot', quote.max_rate_snapshot::text,
			'source_observed_at', quote.source_observed_at,
			'source_valid_until', quote.source_valid_until,
			'platform_markup_bps', quote.platform_markup_bps,
			'merchant_markup_bps', quote.merchant_markup_bps,
			'store_markup_bps', quote.store_markup_bps,
			'rounding_mode', quote.rounding_mode,
			'quoted_pricing_amount', quote.quoted_pricing_amount::text,
			'calculated_payment_amount', quote.calculated_payment_amount::text,
			'expires_at', quote.expires_at,
			'consumed_at', quote.consumed_at,
			'created_at', quote.created_at
		) AS item,
		quote.id::text AS cursor_id`

	// rateQuoteReadFilterPredicates 是附加在 keyset 之后、ORDER BY 之前的可选过滤
	// AND 子句（$4..$10）。零值过滤器命中每个谓词的恒真分支，与无过滤逐字等价。
	// 列表与导出两条 SQL 共用同一段谓词文本，保证过滤语义单一权威。
	rateQuoteReadFilterPredicates = `
		  AND ($4::text = '' OR currency.code = $4::text)
		  AND ($5::text = '' OR asset.network = $5::text)
		  AND ($6::text = '' OR asset.asset_code = $6::text)
		  AND ($7::text = '' OR quote.source_name = $7::text)
		  AND ($8::timestamptz IS NULL OR quote.created_at >= $8::timestamptz)
		  AND ($9::timestamptz IS NULL OR quote.created_at < $9::timestamptz)
		  AND ($10::boolean IS NULL OR (quote.consumed_at IS NOT NULL) = $10::boolean)`

	listRateQuotesSQL = `
		SELECT` + rateQuoteReadColumns + `
		FROM pricing.exchange_rate_quotes AS quote
		JOIN pricing.currencies AS currency
		  ON currency.id = quote.pricing_currency_id
		JOIN chain.chain_assets AS asset
		  ON asset.id = quote.payment_chain_asset_id
		WHERE ($1::boolean OR quote.id < $2::uuid)` + rateQuoteReadFilterPredicates + `
		ORDER BY quote.id DESC
		LIMIT $3`
)

// rateQuoteCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const rateQuoteCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresRateQuoteRepository 只读取公共全局汇率报价（快照）台账元数据。
type PostgresRateQuoteRepository struct {
	queryer postgresQueryer
}

func NewPostgresRateQuoteRepository(
	pool *pgxpool.Pool,
) (*PostgresRateQuoteRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRateQuoteRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRateQuoteRepository 是包内测试缝隙:测试可观测 SQL 与参数,
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresRateQuoteRepository(
	queryer postgresQueryer,
) (*PostgresRateQuoteRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRateQuoteRepository{queryer: queryer}, nil
}

func (repository *PostgresRateQuoteRepository) ListRateQuotes(
	ctx context.Context,
	scope AuthorizationScope,
	cursor rateQuoteCursor,
	fetchLimit int,
	filter RateQuoteListFilter,
) ([]rateQuoteRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present || validCanonicalUUID(cursor.id)
	if err := validateRepositoryCommand(
		ctx,
		scope,
		cursorInputsValid && validRateQuoteListFilter(filter),
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterID := rateQuoteCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listRateQuotesSQL,
		!cursor.present,
		afterID,
		fetchLimit,
		rateQuotePricingCurrencyCodeArg(filter),
		rateQuotePaymentNetworkArg(filter),
		rateQuotePaymentAssetCodeArg(filter),
		rateQuoteSourceNameArg(filter),
		rateQuoteCreatedFromArg(filter),
		rateQuoteCreatedToArg(filter),
		rateQuoteConsumedArg(filter),
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]rateQuoteRow, 0, fetchLimit)
	for rows.Next() {
		var (
			encoded []byte
			id      string
		)
		if err := rows.Scan(&encoded, &id); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		var entry RateQuote
		if err := decodeMetadataJSON(encoded, &entry); err != nil ||
			!validRateQuote(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, rateQuoteRow{
			entry:  entry,
			cursor: encodeRateQuoteCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ RateQuoteRepository = (*PostgresRateQuoteRepository)(nil)
