package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读"每店铺 API 调用来源 IP 允许规则" SQL。语句同时接收 Platform 标志与精确的
// 授权 Merchant UUID 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限
// merchant_id 集合），绝不加载未受约束的行再在应用层过滤。cidr 为 PostgreSQL cidr
// 类型，一律 ::text 输出以原样保留其规范文本表示（如 "203.0.113.0/24"）。
//
// 字段白名单严格排除全部内部标识：rule.id（仅以 ::text 取出用于构造不透明游标，
// 绝不进入响应模型）、store_id（改以 INNER JOIN 出的公共 store_no 暴露）均不出现
// 在响应投影中。store_id 为 NOT NULL FK（ON DELETE RESTRICT），故 INNER JOIN 必命中。
//
// IP 规则是店铺（商户）维度资源：merchant_id 不在本表上，经 JOIN merchant.stores
// 取得，范围谓词施加在 store.merchant_id 上（与 payment-intent / allocation 只读端点
// 同一 merchant-scoped 范式）。
//
// keyset 分页按内部 id 升序（uuid_v7 时间单调、唯一，单列即确定性全序）：$3 为
// noCursor 布尔（首页 true → 放行全部），后续页用 rule.id > 游标 id 取更后的行。
//
// w2cpay_readonly 池保有 merchant.store_ip_rules 全表 SELECT（000004:110-111，全程无
// REVOKE）与 merchant.stores 全表 SELECT（含 store_no / merchant_id，000004:110）；
// 本端点只走 readonly 池。
const (
	storeIPRuleReadColumns = `
		store.store_no,
		rule.cidr::text,
		rule.action,
		rule.description,
		rule.created_at,
		rule.id::text`

	listStoreIPRulesSQL = `
		SELECT` + storeIPRuleReadColumns + `
		FROM merchant.store_ip_rules AS rule
		JOIN merchant.stores AS store ON store.id = rule.store_id
		WHERE ($1::boolean OR store.merchant_id = ANY(($2::text[])::uuid[]))
		  AND ($3::boolean OR rule.id > $4::uuid)
		ORDER BY rule.id
		LIMIT $5`
)

// storeIPRuleCursorSentinelID 是游标缺席时绑定给 $4::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID 只是
// 为了保证参数强制转换在任何执行计划下都不会报错。
const storeIPRuleCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresStoreIPRuleRepository 只读取公共"每店铺 API 调用来源 IP 允许规则"元数据。
type PostgresStoreIPRuleRepository struct {
	queryer postgresQueryer
}

func NewPostgresStoreIPRuleRepository(
	pool *pgxpool.Pool,
) (*PostgresStoreIPRuleRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresStoreIPRuleRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresStoreIPRuleRepository 是包内测试缝隙：测试可观测 SQL 与参数，无需
// 构造真实的 PostgreSQL 连接池。
func newPostgresStoreIPRuleRepository(
	queryer postgresQueryer,
) (*PostgresStoreIPRuleRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresStoreIPRuleRepository{queryer: queryer}, nil
}

func (repository *PostgresStoreIPRuleRepository) ListStoreIPRules(
	ctx context.Context,
	scope AuthorizationScope,
	cursor storeIPRuleCursor,
	fetchLimit int,
) ([]storeIPRuleRow, error) {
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

	afterID := storeIPRuleCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listStoreIPRulesSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]storeIPRuleRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry StoreIPRule
			id    string
		)
		if err := rows.Scan(
			&entry.StoreNo,
			&entry.CIDR,
			&entry.Action,
			&entry.Description,
			&entry.CreatedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validStoreIPRule(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, storeIPRuleRow{
			entry:  entry,
			cursor: encodeStoreIPRuleCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ StoreIPRuleRepository = (*PostgresStoreIPRuleRepository)(nil)
