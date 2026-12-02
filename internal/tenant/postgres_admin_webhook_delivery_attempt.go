package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读全局 webhook 投递尝试(attempt 级)台账 SQL。**这里与其它只读端点的关键差异**(同
// 000062):migrations/000030 对整个 webhook schema `REVOKE ALL FROM PUBLIC`,每张 webhook 表的
// SELECT 除属主外仅授给 w2cpay_backup(000030:728,灾备);**没有任何 admin 运行时角色能直读
// 任何 webhook 表**,且 w2cpay_readonly 连 schema webhook 的 USAGE 都不持有。故本端点**不做
// 直接 SELECT**,而是经 **app 池(w2cpay_api)** 调用 SECURITY DEFINER 只读函数
// webhook.admin_list_webhook_delivery_attempts_v1(migrations/000063)。该函数以定义者
// (w2cpay_table_owner,持 webhook 全部表的 SELECT)身份运行,做 curated 投影,并在函数内部
// 排除响应正文切片 response_body_truncated、密钥版本、签名 plumbing、租约 plumbing 与全部内部
// UUID;它 INNER JOIN webhook.deliveries 以暴露公共父投递号 delivery_no。app 池只需对该函数持
// EXECUTE(000063 授)与 schema webhook 的 USAGE(000031:470 早授)。这与 000058 / 000060 /
// 000061 / 000062 既定的 "app 池调 definer 函数" 池范式一致,而非只读池直读范式。
//
// 投影与游标全在函数内完成:函数返回两列 (item jsonb, cursor_id text)。item 是白名单
// jsonb_build_object(可空 response_status / resolved_ip / remote_ip / response_body_sha256 /
// error_code / duration_ms / completed_at / next_retry_at → JSON null 或缺省 → 指针 nil,与
// decodeMetadataJSON 严格解码相合),cursor_id 是内部 id::text 仅供构造不透明游标(绝不进响应)。
// keyset 分页(内部 id 降序、最新优先)由函数依 (p_no_cursor, p_after_id, p_limit) 三参在内部
// 施加:$1 为 noCursor 布尔(首页 true → 从最新一条起),$2 为游标 id(首页传哨兵、被短路),
// $3 为 fetchLimit。
//
// 函数内含 API 运行时角色校验(session_user 须为 w2cpay_api 成员,否则 42501)与参数边界校验
// (p_limit 须 ∈ [1,10000],否则 22023),与 000058/000060/000061/000062 的 definer 边界同构。
const listWebhookDeliveryAttemptsSQL = `
	SELECT item, cursor_id
	FROM webhook.admin_list_webhook_delivery_attempts_v1($1::boolean, $2::uuid, $3::integer)`

// webhookDeliveryAttemptCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会在函数内短路整个比较子表达式,哨兵永不参与比较;提供一个合法 UUID 只是为了
// 保证参数强制转换在任何执行计划下都不会报错。
const webhookDeliveryAttemptCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresWebhookDeliveryAttemptRepository 只读取公共 curated 全局 webhook 投递尝试台账元数据,
// 经 app 池调用 SECURITY DEFINER 函数(不直读原始表)。
type PostgresWebhookDeliveryAttemptRepository struct {
	queryer postgresQueryer
}

// NewPostgresWebhookDeliveryAttemptRepository 接收 **app 池**(w2cpay_api)——因为读经 SECURITY
// DEFINER 函数完成,app 池只需对该函数持 EXECUTE;只读池(w2cpay_readonly)反而对该函数被
// REVOKE(000063),且本就无任何 webhook 表的直接 SELECT、连 schema USAGE 都不持有,故这里
// 刻意不用只读池。
func NewPostgresWebhookDeliveryAttemptRepository(
	pool *pgxpool.Pool,
) (*PostgresWebhookDeliveryAttemptRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresWebhookDeliveryAttemptRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresWebhookDeliveryAttemptRepository 是包内测试缝隙:测试可观测 SQL 与参数,
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresWebhookDeliveryAttemptRepository(
	queryer postgresQueryer,
) (*PostgresWebhookDeliveryAttemptRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresWebhookDeliveryAttemptRepository{queryer: queryer}, nil
}

func (repository *PostgresWebhookDeliveryAttemptRepository) ListWebhookDeliveryAttempts(
	ctx context.Context,
	scope AuthorizationScope,
	cursor webhookDeliveryAttemptCursor,
	fetchLimit int,
) ([]webhookDeliveryAttemptRow, error) {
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

	afterID := webhookDeliveryAttemptCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listWebhookDeliveryAttemptsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]webhookDeliveryAttemptRow, 0, fetchLimit)
	for rows.Next() {
		var (
			encoded []byte
			id      string
		)
		if err := rows.Scan(&encoded, &id); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		var entry WebhookDeliveryAttempt
		if err := decodeMetadataJSON(encoded, &entry); err != nil ||
			!validWebhookDeliveryAttempt(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, webhookDeliveryAttemptRow{
			entry:  entry,
			cursor: encodeWebhookDeliveryAttemptCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ WebhookDeliveryAttemptRepository = (*PostgresWebhookDeliveryAttemptRepository)(nil)
