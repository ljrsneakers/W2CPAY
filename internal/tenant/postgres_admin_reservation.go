package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读发票金额预留 SQL。语句同时接收 Platform 标志与精确的授权 Merchant UUID
// 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），
// 绝不加载未受约束的行再在应用层过滤。金额列一律 ::text 输出以原样保留精度，
// 可空的 release_reason 以 COALESCE 归一化为空串（released_at 为可空时间戳，由
// jsonb_build_object 原样输出 JSON null）。
//
// 字段白名单严格排除全部内部标识：id、invoice_id、store_id、wallet_id、
// chain_asset_id、base_bucket_id 均不出现在投影中。invoice_no 来自父发票的公共
// 引用（而非内部 UUID）。
//
// 详情按 invoice_no 解析：invoice_amount_reservations.invoice_id 为 NOT NULL
// UNIQUE，故每张发票至多一条预留（1:1）。尽管唯一约束保证 ≤1 行，仍照钱包详情
// 的 fail-closed 惯例取至多两行（LIMIT 2）：恰好命中一行才返回，命中 0 行或 ≥2
// 行（理论歧义）均按 404 处理。
const getReservationSQL = `
	SELECT jsonb_build_object(
			'invoice_no', invoice.invoice_no,
			'base_amount_atomic', res.base_amount_atomic::text,
			'expected_amount_atomic', res.expected_amount_atomic::text,
			'suffix_config_version', res.suffix_config_version,
			'suffix_units', res.suffix_units,
			'suffix_scale', res.suffix_scale,
			'reserved_at', res.reserved_at,
			'expires_at', res.expires_at,
			'reuse_after', res.reuse_after,
			'released_at', res.released_at,
			'release_reason', COALESCE(res.release_reason, '')
		) AS item
	FROM payments.invoices AS invoice
	JOIN payments.invoice_amount_reservations AS res
	  ON res.invoice_id = invoice.id
	WHERE invoice.invoice_no = $3::text
	  AND ($1::boolean OR invoice.merchant_id = ANY(($2::text[])::uuid[]))
	LIMIT 2`

// PostgresReservationRepository 只读取公共发票金额预留观测元数据。
type PostgresReservationRepository struct {
	queryer postgresQueryer
}

func NewPostgresReservationRepository(
	pool *pgxpool.Pool,
) (*PostgresReservationRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresReservationRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresReservationRepository 是包内测试缝隙：测试可观测 SQL 与参数，无需
// 构造真实的 PostgreSQL 连接池。
func newPostgresReservationRepository(
	queryer postgresQueryer,
) (*PostgresReservationRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresReservationRepository{queryer: queryer}, nil
}

func (repository *PostgresReservationRepository) GetReservation(
	ctx context.Context,
	scope AuthorizationScope,
	invoiceNo string,
) (InvoiceReservation, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return InvoiceReservation{}, ErrUnavailable
	}
	// fetchLimit 传 2：详情 SQL 以 LIMIT 2 探测歧义，恰好一行才返回。
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateInvoiceNo(invoiceNo),
		2,
	); err != nil {
		return InvoiceReservation{}, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		getReservationSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		invoiceNo,
	)
	if err != nil {
		return InvoiceReservation{}, postgresReadError(ctx, err)
	}
	defer rows.Close()

	var (
		found InvoiceReservation
		count int
	)
	for rows.Next() {
		var encoded []byte
		if err := rows.Scan(&encoded); err != nil {
			return InvoiceReservation{}, postgresReadError(ctx, err)
		}
		count++
		if count == 1 {
			var item InvoiceReservation
			if err := decodeMetadataJSON(encoded, &item); err != nil ||
				!validInvoiceReservation(item) {
				return InvoiceReservation{}, ErrUnavailable
			}
			found = item
		}
		// count > 1：理论歧义，继续排空结果集，随后按 404 处理（fail-closed）。
	}
	if err := rows.Err(); err != nil {
		return InvoiceReservation{}, postgresReadError(ctx, err)
	}
	if count != 1 {
		return InvoiceReservation{}, ErrNotFound
	}
	return found, nil
}

var _ ReservationRepository = (*PostgresReservationRepository)(nil)
