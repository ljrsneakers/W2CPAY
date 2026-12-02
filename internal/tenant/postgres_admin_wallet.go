package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读钱包 SQL。所有语句都同时接收 Platform 标志与精确的授权 Merchant UUID
// 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），
// 绝不加载未受约束的行再在应用层过滤。金额列一律 ::text 输出以原样保留精度，
// 可空列以 COALESCE 归一化为空串 / JSON null。
//
// 字段白名单严格排除全部内部标识与派生材料：id、merchant_id、chain_asset_id、
// address_canonical、quarantine_reason 均不出现在投影中。merchant_no 来自
// 关联的 merchant.merchants 公共引用（而非内部 UUID）。
//
// 投影以 jsonb_build_object 统一构造（列表与详情共用同一份对象定义），
// 经 decodeMetadataJSON 的 DisallowUnknownFields 严格解码入 Wallet，键集与
// 传输模型一一对应。
const (
	walletReadObject = `jsonb_build_object(
			'merchant_no', am.merchant_no,
			'network', w.network,
			'asset', w.asset,
			'address', w.address,
			'label', COALESCE(w.label, ''),
			'priority', w.priority,
			'status', w.status,
			'health_status', w.health_status,
			'ownership_status', w.ownership_status,
			'ownership_method', COALESCE(w.ownership_method, ''),
			'compliance_status', w.compliance_status,
			'daily_limit', COALESCE(w.daily_limit::text, ''),
			'minimum_amount', COALESCE(w.minimum_amount::text, ''),
			'maximum_amount', COALESCE(w.maximum_amount::text, ''),
			'max_pending_count', w.max_pending_count,
			'current_pending_count', w.current_pending_count,
			'assignment_sequence', w.assignment_sequence,
			'version', w.version,
			'ownership_verified_at', w.ownership_verified_at,
			'compliance_checked_at', w.compliance_checked_at,
			'compliance_valid_until', w.compliance_valid_until,
			'quarantined_at', w.quarantined_at,
			'last_assigned_at', w.last_assigned_at,
			'health_checked_at', w.health_checked_at,
			'created_at', w.created_at,
			'updated_at', w.updated_at
		)`

	// 先在 authorized_merchant 中用 merchant_no + 范围约束确定受权 merchant，
	// 再 JOIN 其钱包。外层 LEFT JOIN 保留“merchant 存在但无钱包”的信号
	// （item 为 NULL），以便与“merchant 不存在 / 不在范围”（无父行 → 404）区分开，
	// 防止跨租户枚举。
	//
	// keyset 分页升序：$4 为 noCursor 布尔（首页 true → 放行全部），后续页用行值
	// 比较 (address, id) > (游标 address, 游标 id) 取更靠后的行。address 与 id 在
	// bounded 中额外作为独立列取出（jsonb 投影保持完全不变，绝不含 id）：address 供
	// keyset 与外层排序，id（uuid_v7，全局唯一）作为 tiebreak 构成确定性全序，消除
	// “同 merchant 同 address 跨 chain_asset 漏项”。外层按独立列
	// (cursor_address, cursor_id) 排序（NULLS LAST）以保持确定性，不依赖 jsonb 内字段
	// 排序（id 根本不在 jsonb 内）。
	listWalletsSQL = `
		WITH authorized_merchant AS (
			SELECT m.id, m.merchant_no
			FROM merchant.merchants AS m
			WHERE m.merchant_no = $3::text
			  AND ($1::boolean OR m.id = ANY(($2::text[])::uuid[]))
		),
		bounded AS (
			SELECT ` + walletReadObject + ` AS item,
				w.address AS cursor_address,
				w.id::text AS cursor_id
			FROM authorized_merchant AS am
			JOIN wallet.wallets AS w
			  ON w.merchant_id = am.id
			WHERE (
				$4::boolean
				OR (w.address, w.id) > ($5::text, $6::uuid)
			)
			ORDER BY w.address, w.id
			LIMIT $7
		)
		SELECT am.merchant_no, bounded.item, bounded.cursor_address, bounded.cursor_id
		FROM authorized_merchant AS am
		LEFT JOIN bounded ON TRUE
		ORDER BY bounded.cursor_address NULLS LAST, bounded.cursor_id NULLS LAST`

	// 详情按 (merchant_no, address) 解析。由于钱包无公开单列唯一键，且
	// wallet.wallets 的唯一约束为 (chain_asset_id, address_canonical)，同一
	// merchant 理论上可能在两个不同 chain_asset 下持有同一地址（多资产 / 多
	// chain_id 复用同一地址）。为 fail-closed，这里取至多两行，仅当恰好命中
	// 一行时返回，命中 0 行或 ≥2 行（歧义）均按 404 处理。
	getWalletSQL = `
		SELECT ` + walletReadObject + ` AS item
		FROM merchant.merchants AS am
		JOIN wallet.wallets AS w
		  ON w.merchant_id = am.id
		WHERE am.merchant_no = $3::text
		  AND w.address = $4::text
		  AND ($1::boolean OR am.id = ANY(($2::text[])::uuid[]))
		LIMIT 2`
)

// walletCursorSentinelID 是游标缺席时绑定给 $6::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const walletCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresWalletRepository 只读取公共钱包（收款地址）观测元数据。
type PostgresWalletRepository struct {
	queryer postgresQueryer
}

func NewPostgresWalletRepository(
	pool *pgxpool.Pool,
) (*PostgresWalletRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresWalletRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresWalletRepository 是包内测试缝隙：测试可观测 SQL 与参数，无需构造
// 真实的 PostgreSQL 连接池。
func newPostgresWalletRepository(
	queryer postgresQueryer,
) (*PostgresWalletRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresWalletRepository{queryer: queryer}, nil
}

func (repository *PostgresWalletRepository) ListWallets(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	cursor walletCursor,
	fetchLimit int,
) ([]walletRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present ||
		(validateWalletAddress(cursor.address) && validCanonicalUUID(cursor.id))
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) && cursorInputsValid,
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterAddress := ""
	afterID := walletCursorSentinelID
	if cursor.present {
		afterAddress = cursor.address
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listWalletsSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		!cursor.present,
		afterAddress,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	foundParent := false
	items := make([]walletRow, 0, fetchLimit)
	for rows.Next() {
		var (
			parentNo      string
			encoded       []byte
			cursorAddress *string
			cursorID      *string
		)
		if err := rows.Scan(&parentNo, &encoded, &cursorAddress, &cursorID); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		foundParent = true
		// 父存在但无钱包：LEFT JOIN 产生的占位行，item 与游标列均为 NULL，跳过。
		if len(encoded) == 0 {
			continue
		}
		if cursorAddress == nil || cursorID == nil {
			return nil, ErrUnavailable
		}
		var item Wallet
		if err := decodeMetadataJSON(encoded, &item); err != nil ||
			item.MerchantNo != parentNo ||
			!validWallet(item) {
			return nil, ErrUnavailable
		}
		// 游标列独立于 jsonb 投影取出，仍按同款严格形态校验后再编码入不透明游标；
		// cursor_address 应与 item.Address（同一 w.address）一致，不一致视为数据异常。
		if !validateWalletAddress(*cursorAddress) ||
			!validCanonicalUUID(*cursorID) ||
			*cursorAddress != item.Address {
			return nil, ErrUnavailable
		}
		items = append(items, walletRow{
			entry:  item,
			cursor: encodeWalletCursor(*cursorAddress, *cursorID),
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

func (repository *PostgresWalletRepository) GetWallet(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	address string,
) (Wallet, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return Wallet{}, ErrUnavailable
	}
	// fetchLimit 传 2：详情 SQL 以 LIMIT 2 探测地址歧义，恰好一行才返回。
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) && validateWalletAddress(address),
		2,
	); err != nil {
		return Wallet{}, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		getWalletSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		address,
	)
	if err != nil {
		return Wallet{}, postgresReadError(ctx, err)
	}
	defer rows.Close()

	var (
		found Wallet
		count int
	)
	for rows.Next() {
		var encoded []byte
		if err := rows.Scan(&encoded); err != nil {
			return Wallet{}, postgresReadError(ctx, err)
		}
		count++
		if count == 1 {
			var item Wallet
			if err := decodeMetadataJSON(encoded, &item); err != nil ||
				!validWallet(item) {
				return Wallet{}, ErrUnavailable
			}
			found = item
		}
		// count > 1：地址歧义，继续排空结果集，随后按 404 处理（fail-closed）。
	}
	if err := rows.Err(); err != nil {
		return Wallet{}, postgresReadError(ctx, err)
	}
	if count != 1 {
		return Wallet{}, ErrNotFound
	}
	return found, nil
}

var _ WalletRepository = (*PostgresWalletRepository)(nil)
