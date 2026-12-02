package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读发票汇率报价 SQL。语句同时接收 Platform 标志与精确的授权 Merchant UUID 数组，
// 并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），绝不加载
// 未受约束的行再在应用层过滤。金额 / 汇率列一律 ::text 输出以原样保留精度，可空列
// （consumed_at）由 jsonb_build_object 原样输出 JSON null。
//
// 字段白名单严格排除全部内部标识与未授权载荷：quote.id、pricing_currency_id、
// rate_pair_id、payment_chain_asset_id 均不出现在投影中；尤其是 source_rates（jsonb）
// 未被授权给 w2cpay_readonly（列级授权见 migrations/000004:136-143），绝不 SELECT /
// 投影。invoice_no 来自父发票的公共引用（而非内部 UUID），quote_no 为报价的公共
// 业务键。
//
// 报价与发票 1:1：payments.invoices.exchange_rate_quote_id 为 NOT NULL UNIQUE，故经
// invoice.exchange_rate_quote_id = quote.id 内连接至多得一行。为 fail-closed，仍以
// LIMIT 2 探测异常重复，恰好命中一行时返回，命中 0 行或 ≥2 行均按 404 处理。
//
// 本端点只走 w2cpay_readonly 池——pricing.exchange_rate_quotes 对 w2cpay_readonly 为
// 列级 SELECT（migrations/000004:136-143，仅授权上述白名单列，不含 source_rates），
// payments.invoices 为列级 SELECT（含 invoice_no / merchant_id / exchange_rate_quote_id，
// 见 000004:120-131 与 000004:127）。app 池（w2cpay_api）无这些 SELECT，直连必 42501。
const getQuoteSQL = `
	SELECT jsonb_build_object(
			'invoice_no', invoice.invoice_no,
			'quote_no', quote.quote_no,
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
		) AS item
	FROM payments.invoices AS invoice
	JOIN pricing.exchange_rate_quotes AS quote
	  ON quote.id = invoice.exchange_rate_quote_id
	WHERE invoice.invoice_no = $3::text
	  AND ($1::boolean OR invoice.merchant_id = ANY(($2::text[])::uuid[]))
	LIMIT 2`

// PostgresQuoteRepository 只读取公共发票汇率报价（快照）观测元数据。
type PostgresQuoteRepository struct {
	queryer postgresQueryer
}

func NewPostgresQuoteRepository(
	pool *pgxpool.Pool,
) (*PostgresQuoteRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresQuoteRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresQuoteRepository 是包内测试缝隙：测试可观测 SQL 与参数，无需构造真实的
// PostgreSQL 连接池。
func newPostgresQuoteRepository(
	queryer postgresQueryer,
) (*PostgresQuoteRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresQuoteRepository{queryer: queryer}, nil
}

func (repository *PostgresQuoteRepository) GetQuote(
	ctx context.Context,
	scope AuthorizationScope,
	invoiceNo string,
) (InvoiceExchangeRateQuote, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return InvoiceExchangeRateQuote{}, ErrUnavailable
	}
	// fetchLimit 传 2：详情 SQL 以 LIMIT 2 探测异常重复，恰好一行才返回。
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateInvoiceNo(invoiceNo),
		2,
	); err != nil {
		return InvoiceExchangeRateQuote{}, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		getQuoteSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		invoiceNo,
	)
	if err != nil {
		return InvoiceExchangeRateQuote{}, postgresReadError(ctx, err)
	}
	defer rows.Close()

	var (
		found InvoiceExchangeRateQuote
		count int
	)
	for rows.Next() {
		var encoded []byte
		if err := rows.Scan(&encoded); err != nil {
			return InvoiceExchangeRateQuote{}, postgresReadError(ctx, err)
		}
		count++
		if count == 1 {
			var item InvoiceExchangeRateQuote
			if err := decodeMetadataJSON(encoded, &item); err != nil ||
				!validInvoiceExchangeRateQuote(item) {
				return InvoiceExchangeRateQuote{}, ErrUnavailable
			}
			found = item
		}
		// count > 1：异常重复，继续排空结果集，随后按 404 处理（fail-closed）。
	}
	if err := rows.Err(); err != nil {
		return InvoiceExchangeRateQuote{}, postgresReadError(ctx, err)
	}
	if count != 1 {
		return InvoiceExchangeRateQuote{}, ErrNotFound
	}
	return found, nil
}

var _ QuoteRepository = (*PostgresQuoteRepository)(nil)
