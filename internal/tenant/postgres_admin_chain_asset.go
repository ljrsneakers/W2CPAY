package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读受信链上资产 SQL。chain.chain_assets 是**平台级全局引用表**——它没有
// merchant_id 列，全站共享——故本语句不施加 merchant 范围谓词（授权由服务层的
// setting.read + PlatformAllowed 断言完成，仓储层仍经 validateRepositoryCommand
// 校验 scope.trusted 与执行上下限，保持与其它只读端点同一 fail-closed 纪律）。
//
// 字段白名单严格排除全部内部标识与派生材料：id（仅以 ::text 取出用于构造不透明
// 游标，绝不进入响应模型）、currency_id（改以 INNER JOIN 出的公共 currency_code
// 暴露）、contract_address_canonical（bytea，仅用于唯一约束）均不出现在响应投影
// 中。currency_id 为 NOT NULL FK（ON DELETE RESTRICT），故 INNER JOIN 必命中。
//
// keyset 分页按内部 id 升序（uuid_v7 时间单调、唯一）：$1 为 noCursor 布尔
// （首页 true → 放行全部），后续页用 asset.id > 游标 id 取更后的行。链上资产的
// 唯一自然键是复合三元组 (network, chain_id, asset_code)，其中 chain_id 为任意
// varchar(64)，编入游标后 base64url 最坏超出 128 字符 cursor 上限，故改用内部 id
// 单列 keyset（照 audit 端点同一实践，id 仅活在不透明游标内、绝不作响应字段）。
//
// w2cpay_readonly 池保有 chain.chain_assets 全表 SELECT（000004:117）与
// pricing.currencies 全表 SELECT（000004:112）；本端点只走 readonly 池。
const (
	chainAssetReadColumns = `
		currency.code,
		asset.network,
		asset.chain_id,
		asset.asset_code,
		asset.token_standard,
		asset.contract_address,
		asset.decimals,
		asset.finality_policy,
		asset.status,
		asset.config_version,
		asset.created_at,
		asset.updated_at,
		asset.id::text`

	listChainAssetsSQL = `
		SELECT` + chainAssetReadColumns + `
		FROM chain.chain_assets AS asset
		JOIN pricing.currencies AS currency
		  ON currency.id = asset.currency_id
		WHERE ($1::boolean OR asset.id > $2::uuid)
		ORDER BY asset.id
		LIMIT $3`
)

// chainAssetCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const chainAssetCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresChainAssetRepository 只读取公共受信链上资产元数据。
type PostgresChainAssetRepository struct {
	queryer postgresQueryer
}

func NewPostgresChainAssetRepository(
	pool *pgxpool.Pool,
) (*PostgresChainAssetRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresChainAssetRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresChainAssetRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresChainAssetRepository(
	queryer postgresQueryer,
) (*PostgresChainAssetRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresChainAssetRepository{queryer: queryer}, nil
}

func (repository *PostgresChainAssetRepository) ListChainAssets(
	ctx context.Context,
	scope AuthorizationScope,
	cursor chainAssetCursor,
	fetchLimit int,
) ([]chainAssetRow, error) {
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

	afterID := chainAssetCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listChainAssetsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]chainAssetRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry ChainAsset
			id    string
		)
		if err := rows.Scan(
			&entry.CurrencyCode,
			&entry.Network,
			&entry.ChainID,
			&entry.AssetCode,
			&entry.TokenStandard,
			&entry.ContractAddress,
			&entry.Decimals,
			&entry.FinalityPolicy,
			&entry.Status,
			&entry.ConfigVersion,
			&entry.CreatedAt,
			&entry.UpdatedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validChainAsset(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, chainAssetRow{
			entry:  entry,
			cursor: encodeChainAssetCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ ChainAssetRepository = (*PostgresChainAssetRepository)(nil)
