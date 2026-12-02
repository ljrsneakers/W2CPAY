package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读 store→wallet 绑定 SQL。语句同时接收 Platform 标志与精确的授权 Merchant
// UUID 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id
// 集合），绝不加载未受约束的行再在应用层过滤。wallet.store_wallets 无 merchant_id
// 列，故先在 authorized_merchant 中用 merchant_no + 范围约束确定受权 merchant，
// 再经 merchant.stores（store_id → merchant_id）派生 merchant 归属。
//
// 字段白名单严格排除全部内部标识：store_id、wallet_id、merchant_id 均不出现在
// 投影中。merchant_no / store_no 来自公共引用（而非内部 UUID）；network / asset /
// address 为链上公开观测（与只读钱包端点同源、同为 readonly 全表授权列）。绑定
// 表列 status / created_at 直投（均 NOT NULL，无需 COALESCE）。
//
// 投影以 jsonb_build_object 统一构造，经 decodeMetadataJSON 的 DisallowUnknownFields
// 严格解码入 StoreWallet，键集与传输模型一一对应。
const (
	storeWalletReadObject = `jsonb_build_object(
			'merchant_no', am.merchant_no,
			'store_no', s.store_no,
			'network', w.network,
			'asset', w.asset,
			'address', w.address,
			'status', sw.status,
			'created_at', sw.created_at
		)`

	// 先在 authorized_merchant 中用 merchant_no + 范围约束确定受权 merchant
	// （merchant_no 为 UNIQUE，至多一行），再 JOIN 其门店与门店上的绑定。外层
	// LEFT JOIN 保留“merchant 存在但无绑定”的信号（item 为 NULL），以便与
	// “merchant 不存在 / 不在范围”（无父行 → 404）区分开，防止跨租户枚举。
	//
	// keyset 分页升序：$4 为 noCursor 布尔（首页 true → 放行全部），后续页用行值
	// 比较 (store_no, wallet_id) > (游标 store_no, 游标 wallet_id) 取更靠后的行。
	// store_no 与 wallet_id 在 bounded 中额外作为独立列取出（jsonb 投影保持完全
	// 不变，绝不含 wallet_id）：store_no 供 keyset 与外层排序，wallet_id（绑定主键
	// 之一）作为 tiebreak 构成确定性全序（同一 store 下可挂载多个钱包）。外层按
	// 独立列 (cursor_store_no, cursor_wallet_id) 排序（NULLS LAST）以保持确定性，
	// 不依赖 jsonb 内字段排序（wallet_id 根本不在 jsonb 内）。
	listStoreWalletsSQL = `
		WITH authorized_merchant AS (
			SELECT m.id, m.merchant_no
			FROM merchant.merchants AS m
			WHERE m.merchant_no = $3::text
			  AND ($1::boolean OR m.id = ANY(($2::text[])::uuid[]))
		),
		bounded AS (
			SELECT ` + storeWalletReadObject + ` AS item,
				s.store_no AS cursor_store_no,
				sw.wallet_id::text AS cursor_wallet_id
			FROM authorized_merchant AS am
			JOIN merchant.stores AS s
			  ON s.merchant_id = am.id
			JOIN wallet.store_wallets AS sw
			  ON sw.store_id = s.id
			JOIN wallet.wallets AS w
			  ON w.id = sw.wallet_id
			WHERE (
				$4::boolean
				OR (s.store_no, sw.wallet_id) > ($5::text, $6::uuid)
			)
			ORDER BY s.store_no, sw.wallet_id
			LIMIT $7
		)
		SELECT am.merchant_no, bounded.item, bounded.cursor_store_no, bounded.cursor_wallet_id
		FROM authorized_merchant AS am
		LEFT JOIN bounded ON TRUE
		ORDER BY bounded.cursor_store_no NULLS LAST, bounded.cursor_wallet_id NULLS LAST`
)

// storeWalletCursorSentinelID 是游标缺席时绑定给 $6::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const storeWalletCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresStoreWalletRepository 只读取公共 store→wallet 绑定观测元数据。
type PostgresStoreWalletRepository struct {
	queryer postgresQueryer
}

func NewPostgresStoreWalletRepository(
	pool *pgxpool.Pool,
) (*PostgresStoreWalletRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresStoreWalletRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresStoreWalletRepository 是包内测试缝隙：测试可观测 SQL 与参数，无需
// 构造真实的 PostgreSQL 连接池。
func newPostgresStoreWalletRepository(
	queryer postgresQueryer,
) (*PostgresStoreWalletRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresStoreWalletRepository{queryer: queryer}, nil
}

func (repository *PostgresStoreWalletRepository) ListStoreWallets(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	cursor storeWalletCursor,
	fetchLimit int,
) ([]storeWalletRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present ||
		(validateStoreNo(cursor.storeNo) && validCanonicalUUID(cursor.walletID))
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) && cursorInputsValid,
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterStoreNo := ""
	afterWalletID := storeWalletCursorSentinelID
	if cursor.present {
		afterStoreNo = cursor.storeNo
		afterWalletID = cursor.walletID
	}

	rows, err := repository.queryer.Query(
		ctx,
		listStoreWalletsSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		!cursor.present,
		afterStoreNo,
		afterWalletID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	foundParent := false
	items := make([]storeWalletRow, 0, fetchLimit)
	for rows.Next() {
		var (
			parentNo       string
			encoded        []byte
			cursorStoreNo  *string
			cursorWalletID *string
		)
		if err := rows.Scan(&parentNo, &encoded, &cursorStoreNo, &cursorWalletID); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		foundParent = true
		// 父存在但无绑定：LEFT JOIN 产生的占位行，item 与游标列均为 NULL，跳过。
		if len(encoded) == 0 {
			continue
		}
		if cursorStoreNo == nil || cursorWalletID == nil {
			return nil, ErrUnavailable
		}
		var item StoreWallet
		if err := decodeMetadataJSON(encoded, &item); err != nil ||
			item.MerchantNo != parentNo ||
			!validStoreWallet(item) {
			return nil, ErrUnavailable
		}
		// 游标列独立于 jsonb 投影取出，仍按同款严格形态校验后再编码入不透明游标；
		// cursor_store_no 应与 item.StoreNo（同一 s.store_no）一致，不一致视为数据异常。
		if !validateStoreNo(*cursorStoreNo) ||
			!validCanonicalUUID(*cursorWalletID) ||
			*cursorStoreNo != item.StoreNo {
			return nil, ErrUnavailable
		}
		items = append(items, storeWalletRow{
			entry:  item,
			cursor: encodeStoreWalletCursor(*cursorStoreNo, *cursorWalletID),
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

var _ StoreWalletRepository = (*PostgresStoreWalletRepository)(nil)
