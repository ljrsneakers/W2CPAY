package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读人工审查案 SQL。语句同时接收 Platform 标志与精确的授权 Merchant UUID 数组，
// 并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），绝不
// 加载未受约束的行再在应用层过滤。
//
// 字段白名单严格排除全部内部标识与敏感材料：id、merchant_id、store_id、
// invoice_id、transaction_id、assigned_user_id、risk_snapshot 均不出现在 SELECT
// 列中。merchant_no 来自关联的 merchant.merchants 公共引用（而非内部 UUID），
// invoice_no 来自 LEFT JOIN payments.invoices 的公共引用（审查案可能未关联发票，
// 以 COALESCE 归一化为空串）。可空的文本 / 状态列一律 COALESCE 为空串；可空时间
// 列（watcher_safe_at / resolved_at）原样返回并在 Go 侧以 *time.Time 承接。
//
// 本端点只走 w2cpay_readonly 池——它保有 payments.manual_review_cases 全表 SELECT
// （migrations/000004_runtime_grants:116）、merchant.merchants 全表 SELECT
// （000004:110）、以及 payments.invoices 的列级 SELECT（000004:120-131，含
// id / invoice_no / merchant_id）。000022 的 REVOKE 只 FROM w2cpay_api、从不动
// readonly，故本端点零迁移零新授权。
const (
	manualReviewCaseReadColumns = `
		mrc.case_no,
		merchant.merchant_no,
		COALESCE(invoice.invoice_no, ''),
		mrc.reason_code,
		mrc.status,
		COALESCE(mrc.opened_from_status, ''),
		mrc.original_cancellation_valid,
		mrc.pending_chain_work,
		mrc.watcher_safe_at,
		COALESCE(mrc.resolution_type, ''),
		COALESCE(mrc.resolution_code, ''),
		COALESCE(mrc.resolution_reason, ''),
		mrc.created_at,
		mrc.resolved_at`

	manualReviewCaseFromClause = `
		FROM payments.manual_review_cases AS mrc
		JOIN merchant.merchants AS merchant
		  ON merchant.id = mrc.merchant_id
		LEFT JOIN payments.invoices AS invoice
		  ON invoice.id = mrc.invoice_id`

	listManualReviewCasesSQL = `
		SELECT` + manualReviewCaseReadColumns + manualReviewCaseFromClause + `
		WHERE ($1::boolean OR mrc.merchant_id = ANY(($2::text[])::uuid[]))
		  AND ($3::text = '' OR mrc.case_no > $3::text)
		  AND ($5::text = '' OR mrc.status = $5::text)
		  AND ($6::text = '' OR mrc.reason_code = $6::text)
		  AND ($7::timestamptz IS NULL OR mrc.created_at >= $7::timestamptz)
		  AND ($8::timestamptz IS NULL OR mrc.created_at < $8::timestamptz)
		  AND ($9::boolean IS NULL OR mrc.pending_chain_work = $9::boolean)
		ORDER BY mrc.case_no
		LIMIT $4`

	getManualReviewCaseSQL = `
		SELECT` + manualReviewCaseReadColumns + manualReviewCaseFromClause + `
		WHERE mrc.case_no = $3::text
		  AND ($1::boolean OR mrc.merchant_id = ANY(($2::text[])::uuid[]))`
)

// PostgresManualReviewCaseRepository 只读取公共人工审查案元数据。
type PostgresManualReviewCaseRepository struct {
	queryer postgresQueryer
}

func NewPostgresManualReviewCaseRepository(
	pool *pgxpool.Pool,
) (*PostgresManualReviewCaseRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresManualReviewCaseRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresManualReviewCaseRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresManualReviewCaseRepository(
	queryer postgresQueryer,
) (*PostgresManualReviewCaseRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresManualReviewCaseRepository{queryer: queryer}, nil
}

func (repository *PostgresManualReviewCaseRepository) ListManualReviewCases(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
	filter ManualReviewCaseListFilter,
) ([]ManualReviewCase, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	// 过滤器合法性纳入仓储层输入校验，做纵深兜底：即便绕过 HTTP / 服务层校验，
	// 非法过滤器也会在此被判为 ErrInvalidRequest，绝不发起查询。
	if err := validateRepositoryCommand(
		ctx,
		scope,
		(after == "" || validateCaseNo(after)) &&
			validManualReviewCaseListFilter(filter),
		fetchLimit,
	); err != nil {
		return nil, err
	}
	// 过滤参数按 $5..$9 追加在 keyset / LIMIT 绑参（$1..$4）之后，顺序须与
	// listManualReviewCasesSQL 中的占位符编号严格一致。
	rows, err := repository.queryer.Query(
		ctx,
		listManualReviewCasesSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		after,
		fetchLimit,
		manualReviewStatusArg(filter),
		manualReviewReasonCodeArg(filter),
		manualReviewCreatedFromArg(filter),
		manualReviewCreatedToArg(filter),
		manualReviewPendingChainWorkArg(filter),
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]ManualReviewCase, 0, fetchLimit)
	for rows.Next() {
		var item ManualReviewCase
		if err := scanManualReviewCase(rows, &item); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validManualReviewCase(item) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

func (repository *PostgresManualReviewCaseRepository) GetManualReviewCase(
	ctx context.Context,
	scope AuthorizationScope,
	caseNo string,
) (ManualReviewCase, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return ManualReviewCase{}, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateCaseNo(caseNo),
		1,
	); err != nil {
		return ManualReviewCase{}, err
	}
	var item ManualReviewCase
	err := scanManualReviewCase(
		repository.queryer.QueryRow(
			ctx,
			getManualReviewCaseSQL,
			scope.PlatformAllowed,
			copyMerchantIDs(scope.MerchantIDs),
			caseNo,
		),
		&item,
	)
	if err != nil {
		return ManualReviewCase{}, postgresReadError(ctx, err)
	}
	if !validManualReviewCase(item) {
		return ManualReviewCase{}, ErrUnavailable
	}
	return item, nil
}

func scanManualReviewCase(scanner postgresRow, item *ManualReviewCase) error {
	return scanner.Scan(
		&item.CaseNo,
		&item.MerchantNo,
		&item.InvoiceNo,
		&item.ReasonCode,
		&item.Status,
		&item.OpenedFromStatus,
		&item.OriginalCancellationValid,
		&item.PendingChainWork,
		&item.WatcherSafeAt,
		&item.ResolutionType,
		&item.ResolutionCode,
		&item.ResolutionReason,
		&item.CreatedAt,
		&item.ResolvedAt,
	)
}

var _ ManualReviewCaseRepository = (*PostgresManualReviewCaseRepository)(nil)
