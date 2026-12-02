package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读"每店铺·每结算资产"唯一金额后缀策略 SQL。语句同时接收 Platform 标志与精确
// 的授权 Merchant UUID 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限
// merchant_id 集合），绝不加载未受约束的行再在应用层过滤。后缀金额为 numeric(78,0)，
// 一律 ::text 输出以原样保留精度。
//
// 字段白名单严格排除全部内部标识：policy.id（仅以 ::text 取出用于构造不透明游标，
// 绝不进入响应模型）、store_id（改以 INNER JOIN 出的公共 store_no 暴露）、
// chain_asset_id（改以 INNER JOIN 出的链上资产公共 network + asset_code 暴露）均不
// 出现在响应投影中。store_id / chain_asset_id 均为 NOT NULL FK（ON DELETE RESTRICT），
// 故两处 INNER JOIN 必命中。
//
// 后缀策略是店铺（商户）维度资源：merchant_id 不在本表上，经 JOIN merchant.stores
// 取得，范围谓词施加在 store.merchant_id 上（与 payment-intent / allocation 只读端点
// 同一 merchant-scoped 范式）。
//
// keyset 分页按内部 id 升序（uuid_v7 时间单调、唯一，单列即确定性全序）：$3 为
// noCursor 布尔（首页 true → 放行全部），后续页用 policy.id > 游标 id 取更后的行。
//
// w2cpay_readonly 池保有 payments.store_amount_suffix_policies 全表 SELECT
// （000022:194-197）、merchant.stores 全表 SELECT（含 store_no / merchant_id，
// 000004:110）与 chain.chain_assets 全表 SELECT（000004:117）；本端点只走 readonly 池。
const (
	amountSuffixPolicyReadColumns = `
		store.store_no,
		asset.network,
		asset.asset_code,
		policy.config_version,
		policy.suffix_min_atomic::text,
		policy.suffix_max_atomic::text,
		policy.suffix_step_atomic::text,
		policy.soft_limit,
		policy.hard_limit,
		policy.status,
		policy.created_at,
		policy.updated_at,
		policy.id::text`

	listAmountSuffixPoliciesSQL = `
		SELECT` + amountSuffixPolicyReadColumns + `
		FROM payments.store_amount_suffix_policies AS policy
		JOIN merchant.stores AS store ON store.id = policy.store_id
		JOIN chain.chain_assets AS asset ON asset.id = policy.chain_asset_id
		WHERE ($1::boolean OR store.merchant_id = ANY(($2::text[])::uuid[]))
		  AND ($3::boolean OR policy.id > $4::uuid)
		ORDER BY policy.id
		LIMIT $5`
)

// amountSuffixPolicyCursorSentinelID 是游标缺席时绑定给 $4::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID 只是
// 为了保证参数强制转换在任何执行计划下都不会报错。
const amountSuffixPolicyCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresAmountSuffixPolicyRepository 只读取公共"每店铺·每结算资产"后缀策略元数据。
type PostgresAmountSuffixPolicyRepository struct {
	queryer postgresQueryer
}

func NewPostgresAmountSuffixPolicyRepository(
	pool *pgxpool.Pool,
) (*PostgresAmountSuffixPolicyRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresAmountSuffixPolicyRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresAmountSuffixPolicyRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresAmountSuffixPolicyRepository(
	queryer postgresQueryer,
) (*PostgresAmountSuffixPolicyRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresAmountSuffixPolicyRepository{queryer: queryer}, nil
}

func (repository *PostgresAmountSuffixPolicyRepository) ListAmountSuffixPolicies(
	ctx context.Context,
	scope AuthorizationScope,
	cursor amountSuffixPolicyCursor,
	fetchLimit int,
) ([]amountSuffixPolicyRow, error) {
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

	afterID := amountSuffixPolicyCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listAmountSuffixPoliciesSQL,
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

	items := make([]amountSuffixPolicyRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry AmountSuffixPolicy
			id    string
		)
		if err := rows.Scan(
			&entry.StoreNo,
			&entry.Network,
			&entry.AssetCode,
			&entry.ConfigVersion,
			&entry.SuffixMinAtomic,
			&entry.SuffixMaxAtomic,
			&entry.SuffixStepAtomic,
			&entry.SoftLimit,
			&entry.HardLimit,
			&entry.Status,
			&entry.CreatedAt,
			&entry.UpdatedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validAmountSuffixPolicy(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, amountSuffixPolicyRow{
			entry:  entry,
			cursor: encodeAmountSuffixPolicyCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ AmountSuffixPolicyRepository = (*PostgresAmountSuffixPolicyRepository)(nil)
