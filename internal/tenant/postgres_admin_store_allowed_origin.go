package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读"店铺 checkout 跨域来源白名单" SQL。语句同时接收 Platform 标志与精确的授权
// Merchant UUID 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id
// 集合），绝不加载未受约束的行再在应用层过滤。
//
// 字段白名单严格排除全部内部标识：origin.id（仅以 ::text 取出用于构造不透明游标，
// 绝不进入响应模型）、store_id（改以 INNER JOIN 出的公共 store_no 暴露）均不出现在
// 响应投影中。store_id 为 NOT NULL FK（ON DELETE RESTRICT），故 INNER JOIN 必命中。
//
// 来源白名单是店铺（商户）维度资源：merchant_id 不在本表上，经 JOIN merchant.stores
// 取得，范围谓词施加在 store.merchant_id 上（与 amount-suffix-policies / payment-intent /
// allocation 只读端点同一 merchant-scoped 范式）。
//
// keyset 分页按内部 id 升序（uuid_v7 时间单调、唯一，单列即确定性全序）：$3 为
// noCursor 布尔（首页 true → 放行全部），后续页用 origin.id > 游标 id 取更后的行。
// verified_at 为可空 timestamptz（NULL → *time.Time nil）；created_at 为 NOT NULL。
//
// w2cpay_readonly 池保有 merchant.store_allowed_origins 全表 SELECT（000004:110-111）
// 与 merchant.stores 全表 SELECT（含 store_no / merchant_id，000004:110）；本端点只走
// readonly 池（000017 的 REVOKE 仅作用于 w2cpay_api，不触及 readonly）。
const (
	storeAllowedOriginReadColumns = `
		store.store_no,
		origin.scheme,
		origin.host,
		origin.port,
		origin.status,
		origin.verified_at,
		origin.created_at,
		origin.id::text`

	listStoreAllowedOriginsSQL = `
		SELECT` + storeAllowedOriginReadColumns + `
		FROM merchant.store_allowed_origins AS origin
		JOIN merchant.stores AS store ON store.id = origin.store_id
		WHERE ($1::boolean OR store.merchant_id = ANY(($2::text[])::uuid[]))
		  AND ($3::boolean OR origin.id > $4::uuid)
		ORDER BY origin.id
		LIMIT $5`
)

// storeAllowedOriginCursorSentinelID 是游标缺席时绑定给 $4::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID 只是
// 为了保证参数强制转换在任何执行计划下都不会报错。
const storeAllowedOriginCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresStoreAllowedOriginRepository 只读取公共"店铺 checkout 跨域来源白名单"元数据。
type PostgresStoreAllowedOriginRepository struct {
	queryer postgresQueryer
}

func NewPostgresStoreAllowedOriginRepository(
	pool *pgxpool.Pool,
) (*PostgresStoreAllowedOriginRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresStoreAllowedOriginRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresStoreAllowedOriginRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresStoreAllowedOriginRepository(
	queryer postgresQueryer,
) (*PostgresStoreAllowedOriginRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresStoreAllowedOriginRepository{queryer: queryer}, nil
}

func (repository *PostgresStoreAllowedOriginRepository) ListStoreAllowedOrigins(
	ctx context.Context,
	scope AuthorizationScope,
	cursor storeAllowedOriginCursor,
	fetchLimit int,
) ([]storeAllowedOriginRow, error) {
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

	afterID := storeAllowedOriginCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listStoreAllowedOriginsSQL,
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

	items := make([]storeAllowedOriginRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry StoreAllowedOrigin
			id    string
		)
		if err := rows.Scan(
			&entry.StoreNo,
			&entry.Scheme,
			&entry.Host,
			&entry.Port,
			&entry.Status,
			&entry.VerifiedAt,
			&entry.CreatedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validStoreAllowedOrigin(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, storeAllowedOriginRow{
			entry:  entry,
			cursor: encodeStoreAllowedOriginCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ StoreAllowedOriginRepository = (*PostgresStoreAllowedOriginRepository)(nil)
