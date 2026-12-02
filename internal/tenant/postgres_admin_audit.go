package tenant

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读审计 SQL。语句同时接收 Platform 标志与精确的授权 Merchant UUID 数组，
// 并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），
// 绝不加载未受约束的行再在应用层过滤。
//
// 字段白名单严格排除全部内部标识与敏感材料：id、user_id、merchant_id、
// store_id、resource_id、mfa_step_up_id、old_data、new_data、ip_address、
// user_agent、request_id、prev_hash、entry_hash 均不出现在投影中。actor_type
// 仅由 (user_id IS NOT NULL) 派生（暴露"是否由用户发起"这一粒度，不含身份）。
// id 仅以 ::text 形式取出用于构造不透明游标（keyset tiebreak），绝不进入
// 响应模型。
//
// keyset 分页最新在前：$3 为 noCursor 布尔（首页 true → 放行全部），后续页
// 用行值比较 (created_at, id) < (游标 created_at, 游标 id) 取更旧的行；
// ORDER BY created_at DESC, id DESC 与 ix_audit_logs_scope_time
// (merchant_id, store_id, created_at DESC) 的排序方向一致。id 为 uuid_v7
// （时间单调），故 (created_at, id) 组合是唯一且稳定的游标。
//
// $7..$11 为可选的服务端过滤谓词，作为附加 AND 子句施加在授权范围与 keyset 之上，
// 绝不改变 ORDER BY / LIMIT / 游标语义（LIMIT 仍绑 $6）——每个谓词的“空/NULL”值都
// 命中恒真分支，故零值过滤器与引入过滤前的语句语义逐字等价。actor_type 过滤把
// 'USER'/'SYSTEM' 翻译为对 (user_id IS NOT NULL) 的判定，与投影中 actor_type 的
// 派生口径完全一致。created_from/created_to 施加半开区间 [from, to)。
const listAuditLogsSQL = `
	SELECT
		audit_log.action,
		audit_log.resource_type,
		(audit_log.user_id IS NOT NULL),
		COALESCE(audit_log.reason, ''),
		audit_log.created_at,
		audit_log.id::text
	FROM audit.audit_logs AS audit_log
	WHERE ($1::boolean OR audit_log.merchant_id = ANY(($2::text[])::uuid[]))
	  AND (
		$3::boolean
		OR (audit_log.created_at, audit_log.id) < ($4::timestamptz, $5::uuid)
	  )
	  AND ($7::text = '' OR audit_log.action = $7::text)
	  AND ($8::text = '' OR audit_log.resource_type = $8::text)
	  AND (
		$9::text = ''
		OR (audit_log.user_id IS NOT NULL) = ($9::text = 'USER')
	  )
	  AND ($10::timestamptz IS NULL OR audit_log.created_at >= $10::timestamptz)
	  AND ($11::timestamptz IS NULL OR audit_log.created_at < $11::timestamptz)
	ORDER BY audit_log.created_at DESC, audit_log.id DESC
	LIMIT $6`

// auditCursorSentinelID 是游标缺席时绑定给 $5::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const auditCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresAuditRepository 只读取公共审计元数据。
type PostgresAuditRepository struct {
	queryer postgresQueryer
}

func NewPostgresAuditRepository(
	pool *pgxpool.Pool,
) (*PostgresAuditRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresAuditRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresAuditRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresAuditRepository(
	queryer postgresQueryer,
) (*PostgresAuditRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresAuditRepository{queryer: queryer}, nil
}

func (repository *PostgresAuditRepository) ListAuditLogs(
	ctx context.Context,
	scope AuthorizationScope,
	cursor auditCursor,
	fetchLimit int,
	filter AuditListFilter,
) ([]auditLogRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present ||
		(validCanonicalUUID(cursor.id) && !cursor.createdAt.IsZero())
	if err := validateRepositoryCommand(
		ctx,
		scope,
		cursorInputsValid && validAuditListFilter(filter),
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterCreatedAt := time.UnixMicro(0).UTC()
	afterID := auditCursorSentinelID
	if cursor.present {
		afterCreatedAt = cursor.createdAt
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listAuditLogsSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		!cursor.present,
		afterCreatedAt,
		afterID,
		fetchLimit,
		auditActionArg(filter),
		auditResourceTypeArg(filter),
		auditActorTypeArg(filter),
		auditCreatedFromArg(filter),
		auditCreatedToArg(filter),
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]auditLogRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry       AuditLog
			actorIsUser bool
			id          string
		)
		if err := rows.Scan(
			&entry.Action,
			&entry.ResourceType,
			&actorIsUser,
			&entry.Reason,
			&entry.CreatedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		entry.ActorType = "SYSTEM"
		if actorIsUser {
			entry.ActorType = "USER"
		}
		if !validAuditLog(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, auditLogRow{
			entry:  entry,
			cursor: encodeAuditCursor(entry.CreatedAt, id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ AuditRepository = (*PostgresAuditRepository)(nil)
