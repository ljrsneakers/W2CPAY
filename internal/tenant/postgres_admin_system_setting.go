package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读全局系统配置台账 SQL。**这里与 rate / observation / webhook 只读端点的边界动机不同**:
// w2cpay_api **本就持有** infra.system_settings 的直接 SELECT / INSERT / UPDATE
// (000004:66,从未撤销),故走 definer 并非因为无法直读,而是**安全关键的纵深防御**:
// infra.system_settings 的 setting_value 在 is_encrypted=true 时存的是**密文 / 密钥材料**。
// 若在 Go 里直读表,一处笔误即可能把密文投影出去。改经 **app 池(w2cpay_api)** 调用
// SECURITY DEFINER 只读函数 infra.admin_list_system_settings_v1(migrations/000066),把
// is_encrypted→NULL 的值遮罩**强制在 SQL 内、definer 的 curated 投影下**完成,使密文永不
// 越过仓储边界。该函数以定义者 w2cpay_table_owner(持 infra.system_settings 全列 SELECT)
// 身份运行,做 curated 投影:对任何加密行以及键名命中凭据 / URL 形态 denylist 的明文行,
// setting_value 一律投影为 JSON null;并排除加密元数据 key_version 与全部内部 UUID
// (id / scope_id / updated_by)。app 池只需对该函数持 EXECUTE(000066 授)与 schema infra
// 的 USAGE(000004:16 早授)。这与 quote / observation / reconciliation-finding / webhook
// 既定的 "app 池调 definer 函数" 池范式一致,而非只读池直读范式。
//
// 投影与游标全在函数内完成:函数返回两列 (item jsonb, cursor_id text)。item 是白名单
// jsonb_build_object(setting_value 在隐藏时为 JSON null、value_withheld 标记之),
// cursor_id 是内部 id::text 仅供构造不透明游标(绝不进响应)。keyset 分页(内部 id 降序、
// 最新优先)由函数依 (p_no_cursor, p_after_id, p_limit) 三参在内部施加:$1 为 noCursor
// 布尔(首页 true → 从最新一条起),$2 为游标 id(首页传哨兵、被短路),$3 为 fetchLimit。
//
// 函数内含 API 运行时角色校验(session_user 须为 w2cpay_api 成员,否则 42501)与参数边界
// 校验(p_limit 须 ∈ [1,10000],否则 22023),与 000058/000060/000062 的 definer 边界同构。
const listSystemSettingsSQL = `
	SELECT item, cursor_id
	FROM infra.admin_list_system_settings_v1($1::boolean, $2::uuid, $3::integer)`

// systemSettingCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页 noCursor=true
// 会在函数内短路整个比较子表达式,哨兵永不参与比较;提供一个合法 UUID 只是为了保证参数强制
// 转换在任何执行计划下都不会报错。
const systemSettingCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresSystemSettingRepository 只读取公共 curated 全局系统配置台账元数据,
// 经 app 池调用 SECURITY DEFINER 函数(不直读原始表),值遮罩由函数在 SQL 内强制。
type PostgresSystemSettingRepository struct {
	queryer postgresQueryer
}

// NewPostgresSystemSettingRepository 接收 **app 池**(w2cpay_api)——因为读经 SECURITY
// DEFINER 函数完成,app 池只需对该函数持 EXECUTE;只读池(w2cpay_readonly)反而对该函数被
// REVOKE(000066),故这里刻意不用只读池。app 池对 infra.system_settings 虽持有直接 SELECT,
// 但本仓储仍**只**经 definer 读取,以确保 is_encrypted 值遮罩恒在 SQL 内完成。
func NewPostgresSystemSettingRepository(
	pool *pgxpool.Pool,
) (*PostgresSystemSettingRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresSystemSettingRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresSystemSettingRepository 是包内测试缝隙:测试可观测 SQL 与参数,
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresSystemSettingRepository(
	queryer postgresQueryer,
) (*PostgresSystemSettingRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresSystemSettingRepository{queryer: queryer}, nil
}

func (repository *PostgresSystemSettingRepository) ListSystemSettings(
	ctx context.Context,
	scope AuthorizationScope,
	cursor systemSettingCursor,
	fetchLimit int,
) ([]systemSettingRow, error) {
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

	afterID := systemSettingCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listSystemSettingsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]systemSettingRow, 0, fetchLimit)
	for rows.Next() {
		var (
			encoded []byte
			id      string
		)
		if err := rows.Scan(&encoded, &id); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		var entry SystemSetting
		if err := decodeMetadataJSON(encoded, &entry); err != nil ||
			!validSystemSetting(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, systemSettingRow{
			entry:  entry,
			cursor: encodeSystemSettingCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ SystemSettingRepository = (*PostgresSystemSettingRepository)(nil)
