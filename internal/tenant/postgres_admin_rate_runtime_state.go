package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读受信来源运行时/健康状态 SQL。pricing.rate_provider_runtime_states 是**平台级
// 全局运营视图**——它没有 merchant_id 列、全站共享——故本语句不施加 merchant 范围
// 谓词（授权由服务层的 setting.read + PlatformAllowed 断言完成，仓储层仍经
// validateRepositoryCommand 校验 scope.trusted 与执行上下限，保持与其它只读端点同一
// fail-closed 纪律）。
//
// ⚠️ w2cpay_readonly 对 pricing.rate_provider_runtime_states 持**全表** SELECT
// （migrations/000024:2247-2249，非列级白名单），数据库层不会拦住任何列泄露——本投影
// 即唯一的泄露边界。据此严格排除：provider_pair_config_id（内部主键，仅以 ::text 取出
// 用于构造不透明游标，绝不进入响应）、lease_owner / lease_generation / lease_expires_at
// （采集租约内部状态）——这些列绝不出现在 SELECT 投影中。
//
// 公共标签经 INNER JOIN 暴露：provider.provider_code / provider.display_name 来自
// pricing.rate_providers（readonly 列级授权见 000024:2185-2198），config.source_name
// 来自 pricing.rate_provider_pair_configs（readonly 列级授权见 000024:2221-2245）。
// 三处 FK 均 NOT NULL（provider_pair_config_id → pair_configs.id ON DELETE CASCADE、
// config.provider_id → providers.id），故三处 INNER JOIN 必命中。可空遥测时间戳
// （last_claimed_at / last_success_at / last_failure_at / last_observation_at）直接
// 取出（NULL → *time.Time nil）；last_error_code / last_http_status / last_latency_ms
// 可空，以 COALESCE(...,'') / COALESCE(...,0) 折叠。
//
// keyset 分页按内部主键 provider_pair_config_id 升序（uuid_v7 时间单调、唯一）：$1 为
// noCursor 布尔（首页 true → 放行全部），后续页用 state.provider_pair_config_id > 游标
// id 取更后的行。该表以 provider_pair_config_id 为主键、1:1 于 pair_configs，故内部
// 主键即天然的单列 keyset（id 仅活在不透明游标内、绝不作响应字段）。
//
// 本端点只走 w2cpay_readonly 池——对上述三表持 SELECT。app 池（w2cpay_api）对
// pricing.rate_provider_runtime_states 无 SELECT，直连必 42501。
const (
	rateRuntimeStateReadColumns = `
		provider.provider_code,
		provider.display_name,
		config.source_name,
		state.source_status,
		state.consecutive_failures,
		state.provider_pair_config_version,
		state.next_poll_at,
		state.last_claimed_at,
		state.last_success_at,
		state.last_failure_at,
		state.last_observation_at,
		COALESCE(state.last_error_code, ''),
		COALESCE(state.last_http_status, 0),
		COALESCE(state.last_latency_ms, 0),
		state.updated_at,
		state.provider_pair_config_id::text`

	listRateRuntimeStatesSQL = `
		SELECT` + rateRuntimeStateReadColumns + `
		FROM pricing.rate_provider_runtime_states AS state
		JOIN pricing.rate_provider_pair_configs AS config
		  ON config.id = state.provider_pair_config_id
		JOIN pricing.rate_providers AS provider
		  ON provider.id = config.provider_id
		WHERE ($1::boolean OR state.provider_pair_config_id > $2::uuid)
		ORDER BY state.provider_pair_config_id
		LIMIT $3`
)

// rateRuntimeStateCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会短路整个比较子表达式，哨兵永不参与比较；提供一个合法 UUID 只是为了
// 保证参数强制转换在任何执行计划下都不会报错。
const rateRuntimeStateCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresRateRuntimeStateRepository 只读取公共受信来源运行时/健康状态元数据。
type PostgresRateRuntimeStateRepository struct {
	queryer postgresQueryer
}

func NewPostgresRateRuntimeStateRepository(
	pool *pgxpool.Pool,
) (*PostgresRateRuntimeStateRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRateRuntimeStateRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRateRuntimeStateRepository 是包内测试缝隙：测试可观测 SQL 与参数，
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresRateRuntimeStateRepository(
	queryer postgresQueryer,
) (*PostgresRateRuntimeStateRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRateRuntimeStateRepository{queryer: queryer}, nil
}

func (repository *PostgresRateRuntimeStateRepository) ListRateRuntimeStates(
	ctx context.Context,
	scope AuthorizationScope,
	cursor rateRuntimeStateCursor,
	fetchLimit int,
) ([]rateRuntimeStateRow, error) {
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

	afterID := rateRuntimeStateCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listRateRuntimeStatesSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]rateRuntimeStateRow, 0, fetchLimit)
	for rows.Next() {
		var (
			entry RateRuntimeState
			id    string
		)
		if err := rows.Scan(
			&entry.ProviderCode,
			&entry.DisplayName,
			&entry.SourceName,
			&entry.SourceStatus,
			&entry.ConsecutiveFailures,
			&entry.ProviderPairConfigVersion,
			&entry.NextPollAt,
			&entry.LastClaimedAt,
			&entry.LastSuccessAt,
			&entry.LastFailureAt,
			&entry.LastObservationAt,
			&entry.LastErrorCode,
			&entry.LastHttpStatus,
			&entry.LastLatencyMs,
			&entry.UpdatedAt,
			&id,
		); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		if !validRateRuntimeState(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, rateRuntimeStateRow{
			entry:  entry,
			cursor: encodeRateRuntimeStateCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ RateRuntimeStateRepository = (*PostgresRateRuntimeStateRepository)(nil)
