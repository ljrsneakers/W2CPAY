package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读支付分配 SQL。语句同时接收 Platform 标志与精确的授权 Merchant UUID 数组，
// 并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），绝不
// 加载未受约束的行再在应用层过滤。金额列一律 ::text 输出以原样保留精度，可空列
// 由 jsonb_build_object 原样输出 JSON null。
//
// 字段白名单严格排除全部内部标识与派生材料：allocation.id、invoice_id、
// blockchain_transaction_id、txn.id、chain_asset_id、raw_payload、
// from/to_address / from/to_address_canonical、amount_atomic 均不出现在投影中。
// invoice_no 来自父发票的公共引用（而非内部 UUID），txid 为链上公开交易标识。
//
// 先在 authorized_invoice 中用 invoice_no + 范围约束确定受权父发票，再 JOIN 其
// 分配与链上交易。外层 LEFT JOIN 保留“发票存在但无分配”的信号（item 为 NULL），
// 以便与“发票不存在 / 不在范围”（无父行 → 404）区分开，防止跨租户枚举。
//
// keyset 分页升序：$4 为 noCursor 布尔（首页 true → 放行全部），后续页用
// allocation.id > 游标 id（uuid_v7 全局唯一，单列即确定性全序）。
//
// w2cpay_api 已被 migrations/000022 撤销 payment_allocations 的 SELECT（app 池
// 直连必 42501），故本端点只走 w2cpay_readonly 池——它保有 payment_allocations
// 全表 SELECT（000004:115）、chain.blockchain_transactions 全表 SELECT
// （000004:117）、以及 payments.invoices 的列级 SELECT（000004:120-131，含
// id / invoice_no / merchant_id）。
const (
	allocationReadObject = `jsonb_build_object(
			'invoice_no', ai.invoice_no,
			'match_method', allocation.match_method,
			'status', allocation.status,
			'allocated_amount_atomic', allocation.allocated_amount_atomic::text,
			'network', txn.network,
			'txid', txn.txid,
			'confirmation_status', txn.confirmation_status,
			'finality_status', txn.finality_status,
			'amount', txn.amount::text,
			'block_number', txn.block_number,
			'block_timestamp', txn.block_timestamp,
			'confirmed_at', txn.confirmed_at,
			'created_at', allocation.created_at,
			'updated_at', allocation.updated_at
		)`

	listAllocationsSQL = `
		WITH authorized_invoice AS (
			SELECT invoice.id, invoice.invoice_no
			FROM payments.invoices AS invoice
			WHERE invoice.invoice_no = $3::text
			  AND ($1::boolean OR invoice.merchant_id = ANY(($2::text[])::uuid[]))
		),
		bounded AS (
			SELECT ` + allocationReadObject + ` AS item,
				allocation.id::text AS cursor_id
			FROM authorized_invoice AS ai
			JOIN payments.payment_allocations AS allocation
			  ON allocation.invoice_id = ai.id
			JOIN chain.blockchain_transactions AS txn
			  ON txn.id = allocation.blockchain_transaction_id
			WHERE (
				$4::boolean
				OR allocation.id > $5::uuid
			)
			ORDER BY allocation.id
			LIMIT $6
		)
		SELECT ai.invoice_no, bounded.item, bounded.cursor_id
		FROM authorized_invoice AS ai
		LEFT JOIN bounded ON TRUE
		ORDER BY bounded.cursor_id NULLS LAST`

	// allocationCursorSentinelID 是游标缺席时绑定给 $5::uuid 的哨兵值。首页
	// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法
	// UUID 只是为了保证参数强制转换在任何执行计划下都不会报错。
	allocationCursorSentinelID = "00000000-0000-0000-0000-000000000000"
)

// PostgresAllocationRepository 只读取公共支付分配（matcher 结果 + 链上确认）
// 观测元数据。
type PostgresAllocationRepository struct {
	queryer postgresQueryer
}

func NewPostgresAllocationRepository(
	pool *pgxpool.Pool,
) (*PostgresAllocationRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresAllocationRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresAllocationRepository 是包内测试缝隙：测试可观测 SQL 与参数，无需
// 构造真实的 PostgreSQL 连接池。
func newPostgresAllocationRepository(
	queryer postgresQueryer,
) (*PostgresAllocationRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresAllocationRepository{queryer: queryer}, nil
}

func (repository *PostgresAllocationRepository) ListAllocations(
	ctx context.Context,
	scope AuthorizationScope,
	invoiceNo string,
	cursor allocationCursor,
	fetchLimit int,
) ([]allocationRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present || validCanonicalUUID(cursor.id)
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateInvoiceNo(invoiceNo) && cursorInputsValid,
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterID := allocationCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listAllocationsSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		invoiceNo,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	foundParent := false
	items := make([]allocationRow, 0, fetchLimit)
	for rows.Next() {
		var (
			parentNo string
			encoded  []byte
			cursorID *string
		)
		if err := rows.Scan(&parentNo, &encoded, &cursorID); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		foundParent = true
		// 父发票存在但无分配：LEFT JOIN 产生的占位行，item 与游标列均为 NULL，跳过。
		if len(encoded) == 0 {
			continue
		}
		if cursorID == nil {
			return nil, ErrUnavailable
		}
		var item Allocation
		if err := decodeMetadataJSON(encoded, &item); err != nil ||
			item.InvoiceNo != parentNo ||
			!validAllocation(item) {
			return nil, ErrUnavailable
		}
		// 游标列独立于 jsonb 投影取出，仍按规范 UUID 形态校验后再编码入不透明游标。
		if !validCanonicalUUID(*cursorID) {
			return nil, ErrUnavailable
		}
		items = append(items, allocationRow{
			entry:  item,
			cursor: encodeAllocationCursor(*cursorID),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	if !foundParent {
		return nil, ErrNotFound
	}
	return items, nil
}

var _ AllocationRepository = (*PostgresAllocationRepository)(nil)
