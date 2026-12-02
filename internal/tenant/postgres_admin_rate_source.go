package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读受信汇率来源 SQL。pricing.rate_providers 是**平台级全局配置表**——它没有
// merchant_id 列，全站共享——故本语句不施加 merchant 范围谓词（授权由服务层的
// setting.read + PlatformAllowed 断言完成，仓储层仍经 validateRepositoryCommand
// 校验 scope.trusted 与执行上下限，保持与其它只读端点同一 fail-closed 纪律）。
//
// 字段白名单严格排除全部内部标识与敏感 / 自由字段：id（内部 UUID）、
// public_metadata（自由 jsonb）均不出现在 SELECT 列中。provider 密钥（凭证引用 /
// 指纹 / TLS SPKI）本就不在本表，且其只读授权（000024:2185-2198）也根本不含
// 任何密钥列。provider_code 是来源的公共唯一引用（DDL 唯一约束
// uq_rate_providers_code），既作 keyset 游标也作稳定排序键。status_reason_code
// 可空（ACTIVE 时为 NULL），以 COALESCE 归一为空串。
//
// w2cpay_readonly 池保有 pricing.rate_providers 的列级 SELECT（000024:2185-2198，
// 覆盖以下全部列）；本端点只走 readonly 池（与其它只读端点一致），app 池的资金
// 写守卫不涉及本配置表。
const (
	rateSourceReadColumns = `
		provider_code,
		display_name,
		trust_domain,
		provider_type,
		status,
		COALESCE(status_reason_code, ''),
		config_version,
		created_at,
		updated_at,
		status_changed_at`

	listRateSourcesSQL = `
		SELECT` + rateSourceReadColumns + `
		FROM pricing.rate_providers
		WHERE ($1::text = '' OR provider_code > $1::text)
		ORDER BY provider_code
		LIMIT $2`
)

// PostgresRateSourceRepository 只读取公共受信汇率来源配置。
type PostgresRateSourceRepository struct {
	queryer postgresQueryer
}

func NewPostgresRateSourceRepository(
	pool *pgxpool.Pool,
) (*PostgresRateSourceRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRateSourceRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRateSourceRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresRateSourceRepository(
	queryer postgresQueryer,
) (*PostgresRateSourceRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRateSourceRepository{queryer: queryer}, nil
}

func (repository *PostgresRateSourceRepository) ListRateSources(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
) ([]RateSource, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		after == "" || validRateSourceCode(after),
		fetchLimit,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		listRateSourcesSQL,
		after,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]RateSource, 0, fetchLimit)
	for rows.Next() {
		var item RateSource
		if err := scanRateSource(rows, &item); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validRateSource(item) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

func scanRateSource(scanner postgresRow, item *RateSource) error {
	return scanner.Scan(
		&item.ProviderCode,
		&item.DisplayName,
		&item.TrustDomain,
		&item.ProviderType,
		&item.Status,
		&item.StatusReasonCode,
		&item.ConfigVersion,
		&item.CreatedAt,
		&item.UpdatedAt,
		&item.StatusChangedAt,
	)
}

var _ RateSourceRepository = (*PostgresRateSourceRepository)(nil)
