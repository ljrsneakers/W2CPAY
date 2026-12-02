package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读支付意图批量导出 SQL。投影严格复用 paymentIntentReadColumns——与只读列表端点
// 字面同构：排除全部内部标识与敏感材料（id、merchant_id、store_id、
// current_invoice_id、pricing_currency_id、request_fingerprint、return_url、
// metadata 均不出现），金额一律 ::text 保真，current_* 经 LEFT JOIN 当前发票暴露。
// 范围在同一条语句内施加（$1 平台放行 / $2 受限 merchant_id 集合），keyset
// intent.payment_id > $3 保证游标严格前进，ORDER BY intent.payment_id 保证稳定升序。
// 可选服务端过滤作为附加谓词叠加在范围与 keyset 之上（$5 当前发票状态 /
// $6..$7 created_at 半开区间 [from, to) / $8 商户订单号 external_order_id /
// $9 当前发票结算结果 funding_outcome / $10 当前发票 review_required 三态布尔），
// 零值过滤等价于恒真谓词、行为与未过滤完全一致；过滤只收窄结果，绝不参与授权范围计算。
//
// 只走 w2cpay_readonly 池——migrations/000022 已从 w2cpay_api 撤销
// payments.payment_intents 的 SELECT，app 池直连必 42501。列级授权见
// migrations/000004（payment_intents 全表 SELECT、merchant.merchants 全表 SELECT、
// payments.invoices 列级 SELECT）。
const exportPaymentIntentsSQL = `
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

// maxExportBatchSize 是单个 keyset 批次的硬上界。导出批次（默认 exportBatchSize=500）
// 远大于交互式列表的 MaxListLimit（100），故导出仓储用独立的批次校验，不复用
// validateRepositoryCommand 的 MaxListLimit+1 上界。
const maxExportBatchSize = 1000

// PostgresPaymentIntentExportRepository 只读取公共支付意图（订单）元数据，逐批供
// 服务层流式导出。
type PostgresPaymentIntentExportRepository struct {
	queryer postgresQueryer
}

func NewPostgresPaymentIntentExportRepository(
	pool *pgxpool.Pool,
) (*PostgresPaymentIntentExportRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresPaymentIntentExportRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresPaymentIntentExportRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresPaymentIntentExportRepository(
	queryer postgresQueryer,
) (*PostgresPaymentIntentExportRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresPaymentIntentExportRepository{queryer: queryer}, nil
}

func (repository *PostgresPaymentIntentExportRepository) ExportPaymentIntentBatch(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	batchSize int,
	filter OrderListFilter,
) ([]PaymentIntent, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateExportRepositoryCommand(
		ctx,
		scope,
		(after == "" || validatePaymentID(after)) && validOrderListFilter(filter),
		batchSize,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		exportPaymentIntentsSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		after,
		batchSize,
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

	items := make([]PaymentIntent, 0, batchSize)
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

// validateExportRepositoryCommand 与 validateRepositoryCommand 同构，唯一区别是批次
// 上界用 maxExportBatchSize（而非 MaxListLimit+1），以容纳更大的导出批次。
func validateExportRepositoryCommand(
	ctx context.Context,
	scope AuthorizationScope,
	inputsValid bool,
	batchSize int,
) error {
	if ctx == nil || !inputsValid ||
		batchSize < 1 || batchSize > maxExportBatchSize {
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

var _ PaymentIntentExportRepository = (*PostgresPaymentIntentExportRepository)(nil)
