package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读全局对账发现台账 SQL。**这里与其它只读端点的关键差异**:
// payments.payment_reconciliation_findings 的 SELECT 仅授给 w2cpay_state_owner
// (000029:471-474,对账写者),w2cpay_backup 经 table_owner 默认权限得读;**没有任何
// admin 运行时角色能直读该表**。故本端点**不做直接 SELECT**,而是经 **app 池(w2cpay_api)**
// 调用 SECURITY DEFINER 只读函数 payments.admin_list_payment_reconciliation_findings_v1
// (migrations/000061)。该函数以定义者(w2cpay_table_owner,持该表及 payments.invoices /
// payments.manual_review_cases 全部列 SELECT)身份运行,做 curated 投影,并在函数内部排除
// 原始证据 evidence jsonb、两个 sha256 指纹与全部内部 UUID;它 INNER JOIN 发票与人工审查案
// 以暴露公共业务身份 invoice_no / case_no。app 池只需对该函数持 EXECUTE(000061 授)与
// schema payments 的 USAGE(000004 早授)。这与 webhook / quote / observation 既定的
// "app 池调 definer 函数" 池范式一致,而非只读池直读范式。
//
// 投影与游标全在函数内完成:函数返回两列 (item jsonb, cursor_id text)。item 是白名单
// jsonb_build_object(金额 ::text 保精度、可空 last_error_code / published_at /
// superseded_at → JSON null 或缺省 → 指针 nil,与 decodeMetadataJSON 严格解码相合),
// cursor_id 是内部 id::text 仅供构造不透明游标(绝不进响应)。keyset 分页(内部 id 降序、
// 最新优先)由函数依 (p_no_cursor, p_after_id, p_limit) 三参在内部施加:$1 为 noCursor
// 布尔(首页 true → 从最新一条起),$2 为游标 id(首页传哨兵、被短路),$3 为 fetchLimit。
//
// 函数内含 API 运行时角色校验(session_user 须为 w2cpay_api 成员,否则 42501)与参数边界
// 校验(p_limit 须 ∈ [1,10000],否则 22023),与 000058/000060 的 definer 边界同构。
const listReconciliationFindingsSQL = `
	SELECT item, cursor_id
	FROM payments.admin_list_payment_reconciliation_findings_v1($1::boolean, $2::uuid, $3::integer)`

// reconciliationFindingCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会在函数内短路整个比较子表达式,哨兵永不参与比较;提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const reconciliationFindingCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresReconciliationFindingRepository 只读取公共 curated 全局对账发现台账元数据,
// 经 app 池调用 SECURITY DEFINER 函数(不直读原始表)。
type PostgresReconciliationFindingRepository struct {
	queryer postgresQueryer
}

// NewPostgresReconciliationFindingRepository 接收 **app 池**(w2cpay_api)——因为读经
// SECURITY DEFINER 函数完成,app 池只需对该函数持 EXECUTE;只读池(w2cpay_readonly)反而
// 对该函数被 REVOKE(000061),且本就无该表任何直接 SELECT,故这里刻意不用只读池。
func NewPostgresReconciliationFindingRepository(
	pool *pgxpool.Pool,
) (*PostgresReconciliationFindingRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresReconciliationFindingRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresReconciliationFindingRepository 是包内测试缝隙:测试可观测 SQL 与参数,
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresReconciliationFindingRepository(
	queryer postgresQueryer,
) (*PostgresReconciliationFindingRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresReconciliationFindingRepository{queryer: queryer}, nil
}

func (repository *PostgresReconciliationFindingRepository) ListReconciliationFindings(
	ctx context.Context,
	scope AuthorizationScope,
	cursor reconciliationFindingCursor,
	fetchLimit int,
) ([]reconciliationFindingRow, error) {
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

	afterID := reconciliationFindingCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listReconciliationFindingsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]reconciliationFindingRow, 0, fetchLimit)
	for rows.Next() {
		var (
			encoded []byte
			id      string
		)
		if err := rows.Scan(&encoded, &id); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		var entry ReconciliationFinding
		if err := decodeMetadataJSON(encoded, &entry); err != nil ||
			!validReconciliationFinding(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, reconciliationFindingRow{
			entry:  entry,
			cursor: encodeReconciliationFindingCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ ReconciliationFindingRepository = (*PostgresReconciliationFindingRepository)(nil)
