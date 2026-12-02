package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读全局原始汇率观测台账 SQL。**这里与其它只读端点的关键差异**:
// pricing.exchange_rate_observations 的 rate / status / observed_at 等调试列不在任何
// admin 运行时角色的直接 SELECT 授权内(000024 REVOKE ALL 后只把 8 个溯源列重授给
// w2cpay_readonly;000024:2183-2184 明文排除原始证据 / 指纹 / 外部 id 摘要)。故本端点
// **不做直接 SELECT**,而是经 **app 池(w2cpay_api)** 调用 SECURITY DEFINER 只读函数
// pricing.admin_list_exchange_rate_observations_v1(migrations/000058)。该函数以定义者
// (w2cpay_table_owner,持 pricing/chain 表 SELECT)身份运行,做 curated 投影 + JOIN,
// 并在函数内部排除全部机密载荷与内部 UUID;app 池只需对该函数持 EXECUTE(000058 授)与
// schema pricing 的 USAGE(000004:16-17 早授)。这与 webhook / quote 既定的
// "app 池调 definer 函数"池范式一致,而非只读池直读范式。
//
// 投影与游标全在函数内完成:函数返回两列 (item jsonb, cursor_id text)。item 是白名单
// jsonb_build_object(汇率 ::text 保精度、可空 received_at / revoked_at → JSON null →
// *time.Time nil,与 decodeMetadataJSON 严格解码相合),cursor_id 是内部 id::text 仅供
// 构造不透明游标(绝不进响应)。keyset 分页(内部 id 降序、最新优先)由函数依
// (p_no_cursor, p_after_id, p_limit) 三参在内部施加:$1 为 noCursor 布尔(首页 true →
// 从最新一条起),$2 为游标 id(首页传哨兵、被短路),$3 为 fetchLimit。
//
// 函数内含 API 运行时角色校验(session_user 须为 w2cpay_api 成员,否则 42501)与参数
// 边界校验(p_limit 须 ∈ [1,10000],否则 22023),与 000023 的 definer 边界同构。
const listRateObservationsSQL = `
	SELECT item, cursor_id
	FROM pricing.admin_list_exchange_rate_observations_v1($1::boolean, $2::uuid, $3::integer)`

// rateObservationCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页
// noCursor=true 会在函数内短路整个比较子表达式,哨兵永不参与比较;提供一个合法 UUID
// 只是为了保证参数强制转换在任何执行计划下都不会报错。
const rateObservationCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresRateObservationRepository 只读取公共 curated 全局原始汇率观测台账元数据,
// 经 app 池调用 SECURITY DEFINER 函数(不直读原始表)。
type PostgresRateObservationRepository struct {
	queryer postgresQueryer
}

// NewPostgresRateObservationRepository 接收 **app 池**(w2cpay_api)——因为读经
// SECURITY DEFINER 函数完成,app 池只需对该函数持 EXECUTE;只读池(w2cpay_readonly)
// 反而对该函数被 REVOKE(000058),故这里刻意不用只读池。
func NewPostgresRateObservationRepository(
	pool *pgxpool.Pool,
) (*PostgresRateObservationRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRateObservationRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRateObservationRepository 是包内测试缝隙:测试可观测 SQL 与参数,
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresRateObservationRepository(
	queryer postgresQueryer,
) (*PostgresRateObservationRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRateObservationRepository{queryer: queryer}, nil
}

func (repository *PostgresRateObservationRepository) ListRateObservations(
	ctx context.Context,
	scope AuthorizationScope,
	cursor rateObservationCursor,
	fetchLimit int,
) ([]rateObservationRow, error) {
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

	afterID := rateObservationCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listRateObservationsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]rateObservationRow, 0, fetchLimit)
	for rows.Next() {
		var (
			encoded []byte
			id      string
		)
		if err := rows.Scan(&encoded, &id); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		var entry RateObservation
		if err := decodeMetadataJSON(encoded, &entry); err != nil ||
			!validRateObservation(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, rateObservationRow{
			entry:  entry,
			cursor: encodeRateObservationCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ RateObservationRepository = (*PostgresRateObservationRepository)(nil)
