package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读"每店铺·每钱包·每结算资产·每名义基础金额"唯一金额后缀分配桶容量占用 SQL。
// 语句同时接收 Platform 标志与精确的授权 Merchant UUID 数组，并在同一条语句内施加范围
// 约束（$1 平台放行、$2 受限 merchant_id 集合），绝不加载未受约束的行再在应用层过滤。
// 全部金额为 numeric(78,0)，一律 ::text 输出以原样保留精度。
//
// 字段白名单严格排除全部内部标识：bucket.id（仅以 ::text 取出用于构造不透明游标，绝不
// 进入响应模型）、store_id（改以 INNER JOIN 出的公共 store_no 暴露）、wallet_id（改以
// INNER JOIN 出的钱包公共链上地址暴露）、chain_asset_id（改以 INNER JOIN 出的链上资产
// 公共 network + asset_code 暴露）均不出现在响应投影中。store_id / wallet_id /
// chain_asset_id 均为 NOT NULL FK（ON DELETE RESTRICT），故三处 INNER JOIN 必命中。
//
// 分配桶是店铺（商户）维度资源：merchant_id 不在本表上，经 JOIN merchant.stores 取得，
// 范围谓词施加在 store.merchant_id 上（与 payment-intent / allocation /
// amount-suffix-policy 只读端点同一 merchant-scoped 范式）。
//
// keyset 分页按内部 id 升序（uuid_v7 时间单调、唯一，单列即确定性全序）：$3 为 noCursor
// 布尔（首页 true → 放行全部），后续页用 bucket.id > 游标 id 取更后的行。
//
// w2cpay_readonly 池保有 payments.amount_allocation_buckets 全表 SELECT（000004:115）、
// merchant.stores 全表 SELECT（含 store_no / merchant_id，000004:110）、wallet.wallets
// 全表 SELECT（含 address，000004:113）与 chain.chain_assets 全表 SELECT（000004:117）；
// 本端点只走 readonly 池。
const (
	amountAllocationBucketReadColumns = `
		store.store_no,
		w.address,
		asset.network,
		asset.asset_code,
		bucket.base_amount_atomic::text,
		bucket.suffix_config_version,
		bucket.suffix_min_atomic::text,
		bucket.suffix_max_atomic::text,
		bucket.suffix_step_atomic::text,
		bucket.theoretical_capacity,
		bucket.soft_limit,
		bucket.hard_limit,
		bucket.active_reservation_count,
		bucket.next_cursor,
		bucket.version,
		bucket.created_at,
		bucket.updated_at,
		bucket.id::text`

	listAmountAllocationBucketsSQL = `
		SELECT` + amountAllocationBucketReadColumns + `
		FROM payments.amount_allocation_buckets AS bucket
		JOIN merchant.stores AS store ON store.id = bucket.store_id
		JOIN wallet.wallets AS w ON w.id = bucket.wallet_id
		JOIN chain.chain_assets AS asset ON asset.id = bucket.chain_asset_id
		WHERE ($1::boolean OR store.merchant_id = ANY(($2::text[])::uuid[]))
		  AND ($3::boolean OR bucket.id > $4::uuid)
		ORDER BY bucket.id
		LIMIT $5`
)

// amountAllocationBucketCursorSentinelID 是游标缺席时绑定给 $4::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID 只是
// 为了保证参数强制转换在任何执行计划下都不会报错。
const amountAllocationBucketCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresAmountAllocationBucketRepository 只读取公共"每店铺·每钱包·每结算资产·
// 每名义基础金额"分配桶容量占用元数据。
type PostgresAmountAllocationBucketRepository struct {
	queryer postgresQueryer
}

func NewPostgresAmountAllocationBucketRepository(
	pool *pgxpool.Pool,
) (*PostgresAmountAllocationBucketRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresAmountAllocationBucketRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresAmountAllocationBucketRepository 是包内测试缝隙：测试可观测 SQL 与参数,
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresAmountAllocationBucketRepository(
	queryer postgresQueryer,
) (*PostgresAmountAllocationBucketRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresAmountAllocationBucketRepository{queryer: queryer}, nil
}

func (repository *PostgresAmountAllocationBucketRepository) ListAmountAllocationBuckets(
	ctx context.Context,
	scope AuthorizationScope,
	cursor amountAllocationBucketCursor,
	fetchLimit int,
) ([]amountAllocationBucketRow, error) {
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

	afterID := amountAllocationBucketCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listAmountAllocationBucketsSQL,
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

	items := make([]amountAllocationBucketRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry AmountAllocationBucket
			id    string
		)
		if err := rows.Scan(
			&entry.StoreNo,
			&entry.WalletAddress,
			&entry.Network,
			&entry.AssetCode,
			&entry.BaseAmountAtomic,
			&entry.SuffixConfigVersion,
			&entry.SuffixMinAtomic,
			&entry.SuffixMaxAtomic,
			&entry.SuffixStepAtomic,
			&entry.TheoreticalCapacity,
			&entry.SoftLimit,
			&entry.HardLimit,
			&entry.ActiveReservationCount,
			&entry.NextCursor,
			&entry.Version,
			&entry.CreatedAt,
			&entry.UpdatedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validAmountAllocationBucket(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, amountAllocationBucketRow{
			entry:  entry,
			cursor: encodeAmountAllocationBucketCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ AmountAllocationBucketRepository = (*PostgresAmountAllocationBucketRepository)(nil)
