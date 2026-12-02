package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读全局孤儿链上交易台账 SQL。本端点经 **app 池(w2cpay_api)**调用 SECURITY DEFINER 只读
// 函数 chain.admin_list_orphan_transactions_v1(migrations/000067),而非直读原始表。该函数以
// 定义者 w2cpay_table_owner(持 schema chain 及 chain.blockchain_transactions 的所有权,故隐式
// 持全列 SELECT)身份运行,做 curated 投影,并在函数内部**排除**原始节点 RPC 载荷 raw_payload、
// 规范化地址 bytea(from_address_canonical / to_address_canonical)与全部内部 UUID;并以
// WHERE match_status = 'UNMATCHED' 只返回孤儿(链上到账、从未分配给发票)行。这与 quote /
// observation / reconciliation-finding / webhook-delivery 既定的 "app 池调 definer 函数"
// 池范式一致。
//
// **诚实说明(此处非权限边界)**:与 000062 等不同,w2cpay_api 本就持有
// chain.blockchain_transactions 的直接 SELECT(000004:48),故此 definer 不构成权限边界,而是
// curation 与一致性收口:读路径只调这一个函数,由它作为排除 raw_payload / 规范化地址 /
// 内部 UUID 的唯一处所。SQL 因此刻意**不**出现 `FROM chain.blockchain_transactions`,只调函数。
//
// 投影与游标全在函数内完成:函数返回两列 (item jsonb, cursor_id text)。item 是白名单
// jsonb_build_object(可空 confirmed_at → JSON null 或缺省 → 指针 nil,与 decodeMetadataJSON
// 严格解码相合),cursor_id 是内部 id::text 仅供构造不透明游标(绝不进响应)。keyset 分页
// (内部 id 降序、最新优先)由函数依 (p_no_cursor, p_after_id, p_limit) 三参在内部施加:$1 为
// noCursor 布尔(首页 true → 从最新一条起),$2 为游标 id(首页传哨兵、被短路),$3 为
// fetchLimit。
//
// 函数内含 API 运行时角色校验(session_user 须为 w2cpay_api 成员,否则 42501)与参数边界
// 校验(p_limit 须 ∈ [1,10000],否则 22023),与 000058/000060/000061/000062 的 definer 边界
// 同构。
const listOrphanTransactionsSQL = `
	SELECT item, cursor_id
	FROM chain.admin_list_orphan_transactions_v1($1::boolean, $2::uuid, $3::integer)`

// orphanTransactionCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页 noCursor=true
// 会在函数内短路整个比较子表达式,哨兵永不参与比较;提供一个合法 UUID 只是为了保证参数强制
// 转换在任何执行计划下都不会报错。
const orphanTransactionCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresOrphanTransactionRepository 只读取公共 curated 全局孤儿链上交易台账元数据,
// 经 app 池调用 SECURITY DEFINER 函数(不直读原始表)。
type PostgresOrphanTransactionRepository struct {
	queryer postgresQueryer
}

// NewPostgresOrphanTransactionRepository 接收 **app 池**(w2cpay_api)——因为读经 SECURITY
// DEFINER 函数完成,函数内的角色校验要求 session_user 须为 w2cpay_api 成员;app 池对该函数持
// EXECUTE(000067 授)且对 schema chain 早已持有 USAGE(000004:16)。只读池(w2cpay_readonly)
// 反而对该函数被 REVOKE(000067),故这里刻意不用只读池。
func NewPostgresOrphanTransactionRepository(
	pool *pgxpool.Pool,
) (*PostgresOrphanTransactionRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresOrphanTransactionRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresOrphanTransactionRepository 是包内测试缝隙:测试可观测 SQL 与参数,
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresOrphanTransactionRepository(
	queryer postgresQueryer,
) (*PostgresOrphanTransactionRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresOrphanTransactionRepository{queryer: queryer}, nil
}

func (repository *PostgresOrphanTransactionRepository) ListOrphanTransactions(
	ctx context.Context,
	scope AuthorizationScope,
	cursor orphanTransactionCursor,
	fetchLimit int,
) ([]orphanTransactionRow, error) {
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

	afterID := orphanTransactionCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listOrphanTransactionsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]orphanTransactionRow, 0, fetchLimit)
	for rows.Next() {
		var (
			encoded []byte
			id      string
		)
		if err := rows.Scan(&encoded, &id); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		var entry OrphanTransaction
		if err := decodeMetadataJSON(encoded, &entry); err != nil ||
			!validOrphanTransaction(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, orphanTransactionRow{
			entry:  entry,
			cursor: encodeOrphanTransactionCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ OrphanTransactionRepository = (*PostgresOrphanTransactionRepository)(nil)
