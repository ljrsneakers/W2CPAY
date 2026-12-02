package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读钱包每日计数器 SQL。语句同时接收 Platform 标志与精确的授权 Merchant UUID
// 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），
// 绝不加载未受约束的行再在应用层过滤。
//
// 字段白名单严格排除全部内部标识：counter.wallet_id 绝不出现在投影中（父钱包由
// merchant_no + address 解析，wallet_id 仅作为 JOIN 键，绝不进入响应或游标）。金额
// 列一律 ::text 输出以原样保留 numeric(78,0) 精度；business_date（date）经
// jsonb_build_object 原样输出 ISO date-only 字符串。
//
// 钱包地址在同一 merchant 下理论上可跨 chain_asset 重复（多资产 / 多 chain_id 复用
// 同一地址，wallet.wallets 唯一约束为 (chain_asset_id, address_canonical)）。故先在
// authorized_wallet 中用 merchant_no + address + 范围约束取至多两行，再由 resolved
// CTE 把“歧义（≥2）/未找到（0）”统一坍缩为空集（foundParent=false → 404），仅当
// 恰好命中一个钱包时才 JOIN 其每日计数器。外层 LEFT JOIN 保留“钱包存在但无计数器”
// 的信号（item 为 NULL），以便与“钱包不存在 / 不在范围 / 地址歧义”（无父行 → 404）
// 区分开，防止跨租户枚举。
//
// keyset 分页按 business_date **降序**（最新业务日优先）：$5 为 noCursor 布尔（首页
// true → 放行全部并从最新一条起），后续页用 counter.business_date < 游标日期取更早
// 的行。business_date 是 (wallet_id, business_date) 主键的一部分，在单个已解析钱包
// 之内唯一，故单列即确定性全序。
//
// w2cpay_readonly 池保有 wallet.wallet_daily_counters 全表 SELECT（000022:194-197），
// readonly 从未被任何迁移撤销该权限，故本端点走只读池；全表 SELECT 意味着 Go 投影
// 是唯一的泄漏边界，故投影严格排除 wallet_id。
const (
	walletDailyCounterReadObject = `jsonb_build_object(
				'business_date', counter.business_date,
				'timezone_snapshot', counter.timezone_snapshot,
				'reserved_amount_atomic', counter.reserved_amount_atomic::text,
				'confirmed_received_amount_atomic', counter.confirmed_received_amount_atomic::text,
				'invoice_count', counter.invoice_count,
				'version', counter.version,
				'updated_at', counter.updated_at
			)`

	listWalletDailyCountersSQL = `
		WITH authorized_wallet AS (
			SELECT w.id
			FROM merchant.merchants AS am
			JOIN wallet.wallets AS w ON w.merchant_id = am.id
			WHERE am.merchant_no = $3::text
			  AND w.address = $4::text
			  AND ($1::boolean OR am.id = ANY(($2::text[])::uuid[]))
			LIMIT 2
		),
		resolved AS (
			SELECT id
			FROM authorized_wallet
			WHERE (SELECT count(*) FROM authorized_wallet) = 1
		),
		bounded AS (
			SELECT ` + walletDailyCounterReadObject + ` AS item,
				counter.business_date::text AS cursor_date
			FROM resolved AS rw
			JOIN wallet.wallet_daily_counters AS counter
			  ON counter.wallet_id = rw.id
			WHERE (
				$5::boolean
				OR counter.business_date < $6::date
			)
			ORDER BY counter.business_date DESC
			LIMIT $7
		)
		SELECT bounded.item, bounded.cursor_date
		FROM resolved AS rw
		LEFT JOIN bounded ON TRUE
		ORDER BY bounded.cursor_date DESC NULLS LAST`

	// walletDailyCounterCursorSentinelDate 是游标缺席时绑定给 $6::date 的哨兵值。
	// 首页 noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法
	// date 只是为了保证参数强制转换在任何执行计划下都不会报错。
	walletDailyCounterCursorSentinelDate = "0001-01-01"
)

// PostgresWalletDailyCounterRepository 只读取公共钱包每日计数器观测元数据。
type PostgresWalletDailyCounterRepository struct {
	queryer postgresQueryer
}

func NewPostgresWalletDailyCounterRepository(
	pool *pgxpool.Pool,
) (*PostgresWalletDailyCounterRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresWalletDailyCounterRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresWalletDailyCounterRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresWalletDailyCounterRepository(
	queryer postgresQueryer,
) (*PostgresWalletDailyCounterRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresWalletDailyCounterRepository{queryer: queryer}, nil
}

func (repository *PostgresWalletDailyCounterRepository) ListDailyCounters(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	address string,
	cursor walletDailyCounterCursor,
	fetchLimit int,
) ([]walletDailyCounterRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present || validBusinessDate(cursor.date)
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) && validateWalletAddress(address) &&
			cursorInputsValid,
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterDate := walletDailyCounterCursorSentinelDate
	if cursor.present {
		afterDate = cursor.date
	}

	rows, err := repository.queryer.Query(
		ctx,
		listWalletDailyCountersSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		address,
		!cursor.present,
		afterDate,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	foundParent := false
	items := make([]walletDailyCounterRow, 0, fetchLimit)
	for rows.Next() {
		var (
			encoded    []byte
			cursorDate *string
		)
		if err := rows.Scan(&encoded, &cursorDate); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		foundParent = true
		// 父钱包存在但无计数器：LEFT JOIN 产生的占位行，item 与游标列均为 NULL，跳过。
		if len(encoded) == 0 {
			continue
		}
		if cursorDate == nil {
			return nil, ErrUnavailable
		}
		var item WalletDailyCounter
		if err := decodeMetadataJSON(encoded, &item); err != nil ||
			!validWalletDailyCounter(item) {
			return nil, ErrUnavailable
		}
		// 游标列独立于 jsonb 投影取出，仍按规范 date 形态校验后再编码入不透明游标；
		// cursor_date 应与 item.BusinessDate（同一 business_date）一致，不一致视为
		// 数据异常。
		if !validBusinessDate(*cursorDate) || *cursorDate != item.BusinessDate {
			return nil, ErrUnavailable
		}
		items = append(items, walletDailyCounterRow{
			entry:  item,
			cursor: encodeWalletDailyCounterCursor(*cursorDate),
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

var _ WalletDailyCounterRepository = (*PostgresWalletDailyCounterRepository)(nil)
