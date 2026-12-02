package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读钱包合规检查历史 SQL。语句同时接收 Platform 标志与精确的授权 Merchant UUID
// 数组，并在同一条语句内施加范围约束（$1 平台放行、$2 受限 merchant_id 集合），
// 绝不加载未受约束的行再在应用层过滤。可空列由 jsonb_build_object 原样输出 JSON
// null（block_number）或经 COALESCE 归一化为空串（block_hash / error_code）。
//
// 字段白名单严格排除全部内部标识与派生材料：check.id、wallet_id、
// address_canonical、evidence_hash（bytea）均不出现在投影中。address 来自父钱包
// 的公共链上引用。
//
// 钱包地址在同一 merchant 下理论上可跨 chain_asset 重复（多资产 / 多 chain_id 复用
// 同一地址，wallet.wallets 唯一约束为 (chain_asset_id, address_canonical)）。故先在
// authorized_wallet 中用 merchant_no + address + 范围约束取至多两行，再由 resolved
// CTE 把“歧义（≥2）/未找到（0）”统一坍缩为空集（foundParent=false → 404），仅当
// 恰好命中一个钱包时才 JOIN 其合规检查。外层 LEFT JOIN 保留“钱包存在但无合规检查”
// 的信号（item 为 NULL），以便与“钱包不存在 / 不在范围 / 地址歧义”（无父行 → 404）
// 区分开，防止跨租户枚举。
//
// keyset 分页升序：$5 为 noCursor 布尔（首页 true → 放行全部），后续页用
// check.id > 游标 id（uuid_v7 全局唯一，单列即确定性全序）。
//
// 可选服务端过滤（$8 result / $9 check_type / $10 checked_from / $11 checked_to）作为
// 附加 WHERE 谓词施加在 bounded CTE 内、keyset 条件之后、ORDER BY / LIMIT 之前，空串
// （文本维）/ NULL（时间维）命中恒真分支即“不过滤”。谓词只收窄不拓宽，ORDER BY /
// 游标 / LIMIT / jsonb 投影一概不变，故与既有分页完全兼容。
//
// 关键：过滤谓词刻意只放在 bounded CTE（对已解析父钱包的合规检查做收窄），绝不上移到
// 外层 SELECT。被过滤掉的检查只是不出现在 bounded；resolved（父钱包）行仍在，外层对
// resolved 的 LEFT JOIN 仍产出一行、foundParent=true——因此“钱包存在但过滤后零结果”
// 仍返回空列表 200，只有“钱包不存在 / 越权 / 地址歧义”（无 resolved 行）才 404。过滤
// 绝不改变 404-vs-空 的判别。
//
// w2cpay_readonly 池保有 wallet.wallet_compliance_checks 全表 SELECT
// （000004:113），readonly 从未被任何迁移撤销该权限，故本端点走只读池。
const (
	complianceReadObject = `jsonb_build_object(
			'address', rw.address,
			'check_type', cc.check_type,
			'result', cc.result,
			'provider', cc.provider,
			'trust_domain', cc.trust_domain,
			'block_number', cc.block_number,
			'block_hash', COALESCE(cc.block_hash, ''),
			'checked_at', cc.checked_at,
			'valid_until', cc.valid_until,
			'error_code', COALESCE(cc.error_code, ''),
			'created_at', cc.created_at
		)`

	listComplianceChecksSQL = `
		WITH authorized_wallet AS (
			SELECT w.id, w.address
			FROM merchant.merchants AS am
			JOIN wallet.wallets AS w ON w.merchant_id = am.id
			WHERE am.merchant_no = $3::text
			  AND w.address = $4::text
			  AND ($1::boolean OR am.id = ANY(($2::text[])::uuid[]))
			LIMIT 2
		),
		resolved AS (
			SELECT id, address
			FROM authorized_wallet
			WHERE (SELECT count(*) FROM authorized_wallet) = 1
		),
		bounded AS (
			SELECT ` + complianceReadObject + ` AS item,
				cc.id::text AS cursor_id
			FROM resolved AS rw
			JOIN wallet.wallet_compliance_checks AS cc
			  ON cc.wallet_id = rw.id
			WHERE (
				$5::boolean
				OR cc.id > $6::uuid
			)
			  AND ($8::text = '' OR cc.result = $8::text)
			  AND ($9::text = '' OR cc.check_type = $9::text)
			  AND ($10::timestamptz IS NULL OR cc.checked_at >= $10::timestamptz)
			  AND ($11::timestamptz IS NULL OR cc.checked_at < $11::timestamptz)
			ORDER BY cc.id
			LIMIT $7
		)
		SELECT rw.address, bounded.item, bounded.cursor_id
		FROM resolved AS rw
		LEFT JOIN bounded ON TRUE
		ORDER BY bounded.cursor_id NULLS LAST`

	// complianceCursorSentinelID 是游标缺席时绑定给 $6::uuid 的哨兵值。首页
	// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法
	// UUID 只是为了保证参数强制转换在任何执行计划下都不会报错。
	complianceCursorSentinelID = "00000000-0000-0000-0000-000000000000"
)

// PostgresWalletComplianceRepository 只读取公共钱包合规检查历史观测元数据。
type PostgresWalletComplianceRepository struct {
	queryer postgresQueryer
}

func NewPostgresWalletComplianceRepository(
	pool *pgxpool.Pool,
) (*PostgresWalletComplianceRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresWalletComplianceRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresWalletComplianceRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresWalletComplianceRepository(
	queryer postgresQueryer,
) (*PostgresWalletComplianceRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresWalletComplianceRepository{queryer: queryer}, nil
}

func (repository *PostgresWalletComplianceRepository) ListComplianceChecks(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	address string,
	cursor complianceCursor,
	fetchLimit int,
	filter WalletComplianceListFilter,
) ([]complianceRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present || validCanonicalUUID(cursor.id)
	// filter 校验作为仓储层纵深兜底：即便绕过 HTTP 校验，非法过滤器也在此被判为
	// ErrInvalidRequest，绝不发起查询。
	if err := validateRepositoryCommand(
		ctx,
		scope,
		validateMerchantNo(merchantNo) && validateWalletAddress(address) &&
			cursorInputsValid && validWalletComplianceListFilter(filter),
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterID := complianceCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listComplianceChecksSQL,
		scope.PlatformAllowed,
		copyMerchantIDs(scope.MerchantIDs),
		merchantNo,
		address,
		!cursor.present,
		afterID,
		fetchLimit,
		complianceResultArg(filter),
		complianceCheckTypeArg(filter),
		complianceCheckedFromArg(filter),
		complianceCheckedToArg(filter),
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	foundParent := false
	items := make([]complianceRow, 0, fetchLimit)
	for rows.Next() {
		var (
			parentAddress string
			encoded       []byte
			cursorID      *string
		)
		if err := rows.Scan(&parentAddress, &encoded, &cursorID); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		foundParent = true
		// 父钱包存在但无合规检查：LEFT JOIN 产生的占位行，item 与游标列均为 NULL，跳过。
		if len(encoded) == 0 {
			continue
		}
		if cursorID == nil {
			return nil, ErrUnavailable
		}
		var item WalletComplianceCheck
		if err := decodeMetadataJSON(encoded, &item); err != nil ||
			item.Address != parentAddress ||
			!validWalletComplianceCheck(item) {
			return nil, ErrUnavailable
		}
		// 游标列独立于 jsonb 投影取出，仍按规范 UUID 形态校验后再编码入不透明游标。
		if !validCanonicalUUID(*cursorID) {
			return nil, ErrUnavailable
		}
		items = append(items, complianceRow{
			entry:  item,
			cursor: encodeComplianceCursor(*cursorID),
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

var _ WalletComplianceRepository = (*PostgresWalletComplianceRepository)(nil)
