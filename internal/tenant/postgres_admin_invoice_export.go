package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读发票批量导出 SQL。投影严格复用 invoiceReadColumns——与只读列表端点字面同构：
// 排除全部内部标识与敏感材料（id、merchant_id、store_id、wallet_id、chain_asset_id、
// payment_intent_id、exchange_rate_quote_id、supersedes_invoice_id、checkout_token_*、
// payment_address_canonical、client_ip、metadata_snapshot 均不出现），金额一律 ::text
// 保真，payment_id 来自关联的 payment_intents 公共引用。范围在同一条语句内施加（$1 平台
// 放行 / $2 受限 merchant_id 集合），keyset invoice.invoice_no > $3 保证游标严格前进，
// ORDER BY invoice.invoice_no 保证稳定升序。可选服务端过滤作为附加谓词叠加在范围与
// keyset 之上（$5 发票状态 / $6..$7 created_at 半开区间 [from, to) / $8 商户订单号
// external_order_id / $9 结算结果 funding_outcome / $10 review_required 三态布尔），
// 零值过滤等价于恒真谓词、行为与未过滤完全一致；过滤只收窄结果，绝不参与授权范围计算。
//
// 只走 w2cpay_readonly 池——invoices 对 readonly 是列级 SELECT（migrations/000004:120-131，
// 含 invoice_no / status / 各金额 / created_at / funding_outcome / review_required 等
// 本投影所需列），payment_intents 全表 SELECT。external_order_id 经既有
// JOIN payments.payment_intents 匹配（为暴露 payment_id 本就存在），零新 JOIN。
const exportInvoicesSQL = `
	SELECT` + invoiceReadColumns + `
	FROM payments.invoices AS invoice
	JOIN payments.payment_intents AS intent
	  ON intent.id = invoice.payment_intent_id
	WHERE ($1::boolean OR invoice.merchant_id = ANY(($2::text[])::uuid[]))
	  AND ($3::text = '' OR invoice.invoice_no > $3::text)
	  AND ($5::text = '' OR invoice.status = $5::text)
	  AND ($6::timestamptz IS NULL OR invoice.created_at >= $6::timestamptz)
	  AND ($7::timestamptz IS NULL OR invoice.created_at < $7::timestamptz)
	  AND ($8::text = '' OR intent.external_order_id = $8::text)
	  AND ($9::text = '' OR invoice.funding_outcome = $9::text)
	  AND ($10::boolean IS NULL OR invoice.review_required = $10::boolean)
	ORDER BY invoice.invoice_no
	LIMIT $4`

// PostgresInvoiceExportRepository 只读取公共发票元数据，逐批供服务层流式导出。
type PostgresInvoiceExportRepository struct {
	queryer postgresQueryer
}

func NewPostgresInvoiceExportRepository(
	pool *pgxpool.Pool,
) (*PostgresInvoiceExportRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresInvoiceExportRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresInvoiceExportRepository 是包内测试缝隙：测试可观测 SQL 与参数，无需构造
// 真实的 PostgreSQL 连接池。
func newPostgresInvoiceExportRepository(
	queryer postgresQueryer,
) (*PostgresInvoiceExportRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresInvoiceExportRepository{queryer: queryer}, nil
}

func (repository *PostgresInvoiceExportRepository) ExportInvoiceBatch(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	batchSize int,
	filter OrderListFilter,
) ([]Invoice, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	// 复用支付意图导出的批次校验：批次上界用 maxExportBatchSize（而非 MaxListLimit+1）。
	if err := validateExportRepositoryCommand(
		ctx,
		scope,
		(after == "" || validateInvoiceNo(after)) && validOrderListFilter(filter),
		batchSize,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		exportInvoicesSQL,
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

	items := make([]Invoice, 0, batchSize)
	for rows.Next() {
		var item Invoice
		if err := scanInvoice(rows, &item); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validInvoice(item) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ InvoiceExportRepository = (*PostgresInvoiceExportRepository)(nil)
