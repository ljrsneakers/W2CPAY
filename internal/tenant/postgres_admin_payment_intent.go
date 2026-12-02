package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读支付意图 SQL。语句同时接收 Platform 标志与精确的授权 Merchant UUID 数组，
// 并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），绝不
// 加载未受约束的行再在应用层过滤。金额列一律 ::text 输出以原样保留精度。
//
// 字段白名单严格排除全部内部标识与敏感材料：id、merchant_id、store_id、
// current_invoice_id、pricing_currency_id、request_fingerprint、return_url、
// metadata 均不出现在 SELECT 列中。merchant_no 来自关联的 merchant.merchants
// 公共引用（而非内部 UUID）。current_* 列经 LEFT JOIN payments.invoices（当前
// 发票）暴露，可空列以 COALESCE 归一化为空串——支付意图尚无发票时这些列为空。
//
// w2cpay_api 已被 migrations/000022 撤销 payment_intents / payment_allocations
// 的 SELECT（app 池直连必 42501），故本端点只走 w2cpay_readonly 池——它保有
// payment_intents 全表 SELECT（000004:114）、merchant.merchants 全表 SELECT
// （000004:110）、以及 payments.invoices 的列级 SELECT（000004:120-131，含
// invoice_no / status / funding_outcome / 各金额）。
const (
	paymentIntentReadColumns = `
		intent.payment_id,
		merchant.merchant_no,
		intent.external_order_id,
		intent.pricing_currency_code,
		intent.pricing_amount::text,
		COALESCE(intent.description, ''),
		intent.invoice_attempt_count,
		COALESCE(current_invoice.invoice_no, ''),
		COALESCE(current_invoice.status, ''),
		COALESCE(current_invoice.funding_outcome, ''),
		COALESCE(current_invoice.expected_payment_amount::text, ''),
		COALESCE(current_invoice.received_payment_amount::text, ''),
		COALESCE(current_invoice.confirmed_payment_amount::text, ''),
		intent.created_at,
		intent.updated_at`

	listPaymentIntentsSQL = `
		SELECT` + paymentIntentReadColumns + `
		FROM payments.payment_intents AS intent
		JOIN merchant.merchants AS merchant
		  ON merchant.id = intent.merchant_id
		LEFT JOIN payments.invoices AS current_invoice
		  ON current_invoice.id = intent.current_invoice_id
		WHERE ($1::boolean OR intent.merchant_id = ANY(($2::text[])::uuid[]))
		  AND ($3::text = '' OR intent.payment_id > $3::text)
		  AND ($5::text = '' OR current_invoice.status = $5::text)
		  AND ($6::timestamptz IS NULL OR intent.created_at >= $6::timestamptz)
		  AND ($7::timestamptz IS NULL OR intent.created_at < $7::timestamptz)
		  AND ($8::text = '' OR intent.external_order_id = $8::text)
		  AND ($9::text = '' OR current_invoice.funding_outcome = $9::text)
		  AND ($10::boolean IS NULL OR current_invoice.review_required = $10::boolean)
		ORDER BY intent.payment_id
		LIMIT $4`
)

// PostgresPaymentIntentRepository 只读取公共支付意图（订单）元数据。
type PostgresPaymentIntentRepository struct {
	queryer postgresQueryer
}

func NewPostgresPaymentIntentRepository(
	pool *pgxpool.Pool,
) (*PostgresPaymentIntentRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresPaymentIntentRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresPaymentIntentRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresPaymentIntentRepository(
	queryer postgresQueryer,
) (*PostgresPaymentIntentRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresPaymentIntentRepository{queryer: queryer}, nil
}

func (repository *PostgresPaymentIntentRepository) ListPaymentIntents(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
	filter OrderListFilter,
) ([]PaymentIntent, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		(after == "" || validatePaymentID(after)) && validOrderListFilter(filter),
		fetchLimit,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		listPaymentIntentsSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		after,
		fetchLimit,
		statusFilterArg(filter),
		createdFromArg(filter),
		createdToArg(filter),
		externalOrderIDArg(filter),
		fundingOutcomeFilterArg(filter),
		reviewRequiredArg(filter),
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]PaymentIntent, 0, fetchLimit)
	for rows.Next() {
		var item PaymentIntent
		if err := scanPaymentIntent(rows, &item); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validPaymentIntent(item) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

func scanPaymentIntent(scanner postgresRow, item *PaymentIntent) error {
	return scanner.Scan(
		&item.PaymentID,
		&item.MerchantNo,
		&item.ExternalOrderID,
		&item.PricingCurrencyCode,
		&item.PricingAmount,
		&item.Description,
		&item.InvoiceAttemptCount,
		&item.CurrentInvoiceNo,
		&item.CurrentStatus,
		&item.CurrentFundingOutcome,
		&item.ExpectedPaymentAmount,
		&item.ReceivedPaymentAmount,
		&item.ConfirmedPaymentAmount,
		&item.CreatedAt,
		&item.UpdatedAt,
	)
}

var _ PaymentIntentRepository = (*PostgresPaymentIntentRepository)(nil)
