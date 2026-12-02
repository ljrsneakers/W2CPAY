package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读计价币种 SQL。pricing.currencies 是**平台级全局引用表**——它没有
// merchant_id 列，全站共享——故本语句不施加 merchant 范围谓词（授权由服务层的
// setting.read + PlatformAllowed 断言完成，仓储层仍经 validateRepositoryCommand
// 校验 scope.trusted 与执行上下限，保持与其它只读端点同一 fail-closed 纪律）。
//
// 字段白名单严格排除全部内部标识与自由字段：id（内部 UUID）、metadata（可能含
// 任意内部键）均不出现在 SELECT 列中。code 是币种的公共唯一引用（DDL 唯一约束
// uq_currencies_code），既作 keyset 游标也作稳定排序键。金额相关列此表无（币种
// 定义仅含 display/calculation 十进制位数，为小整数，直接返回）。
//
// w2cpay_readonly 池保有 pricing.currencies 全表 SELECT（000004:112）；本端点
// 只走 readonly 池（与其它只读端点一致），app 池的资金写守卫不涉及本引用表。
const (
	currencyReadColumns = `
		code,
		kind,
		name,
		symbol,
		display_decimals,
		calculation_decimals,
		status,
		created_at,
		updated_at`

	listCurrenciesSQL = `
		SELECT` + currencyReadColumns + `
		FROM pricing.currencies
		WHERE ($1::text = '' OR code > $1::text)
		ORDER BY code
		LIMIT $2`
)

// PostgresCurrencyRepository 只读取公共计价币种定义。
type PostgresCurrencyRepository struct {
	queryer postgresQueryer
}

func NewPostgresCurrencyRepository(
	pool *pgxpool.Pool,
) (*PostgresCurrencyRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresCurrencyRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresCurrencyRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresCurrencyRepository(
	queryer postgresQueryer,
) (*PostgresCurrencyRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresCurrencyRepository{queryer: queryer}, nil
}

func (repository *PostgresCurrencyRepository) ListCurrencies(
	ctx context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
) ([]PricingCurrency, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	if err := validateRepositoryCommand(
		ctx,
		scope,
		after == "" || validPricingCurrencyCode(after),
		fetchLimit,
	); err != nil {
		return nil, err
	}
	rows, err := repository.queryer.Query(
		ctx,
		listCurrenciesSQL,
		after,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]PricingCurrency, 0, fetchLimit)
	for rows.Next() {
		var item PricingCurrency
		if err := scanPricingCurrency(rows, &item); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validPricingCurrency(item) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

func scanPricingCurrency(scanner postgresRow, item *PricingCurrency) error {
	return scanner.Scan(
		&item.Code,
		&item.Kind,
		&item.Name,
		&item.Symbol,
		&item.DisplayDecimals,
		&item.CalculationDecimals,
		&item.Status,
		&item.CreatedAt,
		&item.UpdatedAt,
	)
}

var _ CurrencyRepository = (*PostgresCurrencyRepository)(nil)
