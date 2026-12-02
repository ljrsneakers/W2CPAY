package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读发票 SQL。所有语句都同时接收 Platform 标志与精确的授权 Merchant UUID
// 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），
// 绝不加载未受约束的行再在应用层过滤。金额列一律 ::text 输出以原样保留精度。
//
// 字段白名单严格排除全部内部标识与敏感材料：id、merchant_id、store_id、
// wallet_id、chain_asset_id、payment_intent_id、exchange_rate_quote_id、
// supersedes_invoice_id、checkout_token_*、payment_address_canonical、
// client_ip、metadata_snapshot 均不出现在 SELECT 列中。payment_id 来自
// 关联的 payment_intents 公共引用（而非内部 UUID）。
const (
	invoiceReadColumns = `
		invoice.invoice_no,
		intent.payment_id,
		invoice.attempt_no,
		invoice.network,
		invoice.asset,
		invoice.token_contract,
		invoice.asset_decimals,
		invoice.payment_address,
		invoice.base_payment_amount::text,
		invoice.expected_payment_amount::text,
		invoice.received_payment_amount::text,
		invoice.confirmed_payment_amount::text,
		invoice.exchange_rate::text,
		invoice.rate_source,
		invoice.status,
		invoice.funding_outcome,
		invoice.review_required,
		invoice.invoice_version,
		invoice.created_at,
		invoice.detected_at,
		invoice.paid_at,
		invoice.expires_at,
		invoice.expired_at,
		invoice.cancelled_at,
		invoice.matching_until,
		invoice.reuse_after,
		invoice.updated_at`

	listInvoicesSQL = `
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

	getInvoiceSQL = `
		SELECT` + invoiceReadColumns + `
		FROM payments.invoices AS invoice
		JOIN payments.payment_intents AS intent
		  ON intent.id = invoice.payment_intent_id
		WHERE invoice.invoice_no = $3::text
		  AND ($1::boolean OR invoice.merchant_id = ANY(($2::text[])::uuid[]))`

	// 状态历史表无 merchant_id，故先在 authorized_invoice 中用 invoice_no +
	// 范围约束确定受权发票，再 JOIN 历史。外层 LEFT JOIN 保留“发票存在但无
	// 历史”的信号（item 为 NULL），以便与“发票不存在/不在范围”（无父行 → 404）
	// 区分开，防止跨租户枚举。
	listInvoiceStatusHistorySQL = `
		WITH authorized_invoice AS (
			SELECT invoice.id, invoice.invoice_no
			FROM payments.invoices AS invoice
			WHERE invoice.invoice_no = $3::text
			  AND ($1::boolean OR invoice.merchant_id = ANY(($2::text[])::uuid[]))
		),
		bounded AS (
			SELECT jsonb_build_object(
				'from_status', COALESCE(history.from_status, ''),
				'to_status', history.to_status,
				'invoice_version', history.invoice_version,
				'cause_type', history.cause_type,
				'actor_type', history.actor_type,
				'reason_code', history.reason_code,
				'reason', COALESCE(history.reason, ''),
				'created_at', history.created_at
			) AS item
			FROM authorized_invoice AS ai
			JOIN payments.invoice_status_history AS history
			  ON history.invoice_id = ai.id
			WHERE ($4::bigint = 0 OR history.invoice_version > $4::bigint)
			ORDER BY history.invoice_version
			LIMIT $5
		)
		SELECT ai.invoice_no, bounded.item
		FROM authorized_invoice AS ai
		LEFT JOIN bounded ON TRUE
		ORDER BY (bounded.item->>'invoice_version')::bigint NULLS LAST`
)

// PostgresInvoiceRepository 只读取公共发票元数据。
type PostgresInvoiceRepository struct {
	queryer postgresQueryer
}

func NewPostgresInvoiceRepository(
	pool *pgxpool.Pool,
) (*PostgresInvoiceRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresInvoiceRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresInvoiceRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresInvoiceRepository(
	queryer postgresQueryer,
) (*PostgresInvoiceRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresInvoiceRepository{queryer: queryer}, nil
}

func (repository *PostgresInvoiceRepository) ListInvoices(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
	filter OrderListFilter,
) ([]Invoice, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		(after == "" || validateInvoiceNo(after)) && validOrderListFilter(filter),
		fetchLimit,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		listInvoicesSQL,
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

	items := make([]Invoice, 0, fetchLimit)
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

func (repository *PostgresInvoiceRepository) GetInvoice(
	ctx context.Context,
	scope AuthorizationScope,
	invoiceNo string,
) (Invoice, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return Invoice{}, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateInvoiceNo(invoiceNo),
		1,
	); err != nil {
		return Invoice{}, err
	}
	var item Invoice
	err := scanInvoice(
		repository.queryer.QueryRow(
			ctx,
			getInvoiceSQL,
			scope.PlatformAllowed,
			copyMerchantIDs(scope.MerchantIDs),
			invoiceNo,
		),
		&item,
	)
	if err != nil {
		return Invoice{}, postgresReadError(ctx, err)
	}
	if !validInvoice(item) {
		return Invoice{}, ErrUnavailable
	}
	return item, nil
}

func (repository *PostgresInvoiceRepository) ListInvoiceStatusHistory(
	ctx context.Context,
	scope AuthorizationScope,
	invoiceNo string,
	afterVersion int64,
	fetchLimit int,
) ([]InvoiceStatusHistoryEntry, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateInvoiceNo(invoiceNo) && afterVersion >= 0,
		fetchLimit,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		listInvoiceStatusHistorySQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		invoiceNo,
		afterVersion,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	foundParent := false
	items := make([]InvoiceStatusHistoryEntry, 0, fetchLimit)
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
		var item InvoiceStatusHistoryEntry
		if err := decodeMetadataJSON(encoded, &item); err != nil ||
			!validInvoiceStatusHistoryEntry(item) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	if !foundParent {
		return nil, ErrNotFound
	}
	return items, nil
}

func scanInvoice(scanner postgresRow, item *Invoice) error {
	return scanner.Scan(
		&item.InvoiceNo,
		&item.PaymentID,
		&item.AttemptNo,
		&item.Network,
		&item.Asset,
		&item.TokenContract,
		&item.AssetDecimals,
		&item.PaymentAddress,
		&item.BasePaymentAmount,
		&item.ExpectedPaymentAmount,
		&item.ReceivedPaymentAmount,
		&item.ConfirmedPaymentAmount,
		&item.ExchangeRate,
		&item.RateSource,
		&item.Status,
		&item.FundingOutcome,
		&item.ReviewRequired,
		&item.Version,
		&item.CreatedAt,
		&item.DetectedAt,
		&item.PaidAt,
		&item.ExpiresAt,
		&item.ExpiredAt,
		&item.CancelledAt,
		&item.MatchingUntil,
		&item.ReuseAfter,
		&item.UpdatedAt,
	)
}

var _ InvoiceRepository = (*PostgresInvoiceRepository)(nil)
