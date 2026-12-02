package tenant

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// SystemSetting 仅包含面向管理员的公共、**非密**系统配置元数据。infra.system_settings
// (migrations/000002:1137)是带作用域(scope_type ∈ PLATFORM / MERCHANT / STORE)的
// 键值配置台账:每行记录一个 setting_key、一个 jsonb setting_value、一个 is_encrypted 标记,
// 以及乐观并发版本 version 与 updated_at。它属平台级配置数据,读授权归属 setting.read
// (与币种 / 链上资产 / 汇率对 / 报价台账 / 原始观测 / 对账发现 / webhook 投递同属"平台
// 引用/配置/取证"一类),并在服务层断言平台范围。
//
// **机密边界(安全关键)**:当 is_encrypted 为真时,setting_value 存的是**密文 / 密钥
// 材料**,key_version 记录信封密钥代次。为杜绝任何密文外泄:读经 app 池调用 SECURITY
// DEFINER 只读函数 infra.admin_list_system_settings_v1(migrations/000066),值遮罩在
// **SQL 内**完成而非 Go 内——
//   - 对**任何** is_encrypted=true 行,setting_value 一律投影为 JSON null(密文永不进入
//     结果集);
//   - 对 is_encrypted=false 但键名命中凭据 / URL 形态denylist(secret / password /
//     token / credential / private / api_key / hmac / salt / kms / dek / kek /
//     signing / cipher / nonce / dsn / conn(ection)_str / webhook / callback /
//     endpoint / url / uri)的行,其值也遮罩为 null(system_settings 无种子行,无法枚举
//     具体键,故以此保守模式泛化"存疑即遮罩");
//   - 单一布尔 value_withheld 驱动遮罩:setting_value 恰在 value_withheld 为真时为 null,
//     而 value_withheld 在 is_encrypted 为真时必为真——故加密值在结构上不可能被投影。
//
// 与 000058/000060/000062 不同:那些表**没有任何 admin 运行时角色**能直读,而
// w2cpay_api **本就持有** infra.system_settings 的直接 SELECT / INSERT / UPDATE
// (000004:66,从未撤销)。此处 definer 不是访问边界的绕行,而是**纵深防御的投影守卫**:
// 它把 is_encrypted→NULL 的遮罩强制在 SQL 内、definer 的 curated 投影下完成,使密文即便
// 在 Go 层出错也永不越过仓储边界。app 池只需对函数持 EXECUTE。
//
// 内部数据库标识与加密元数据一律排除在本传输模型之外:
//   - 内部 UUID:system_settings.id(仅以 ::text 取出用于构造不透明游标,绝不进入响应)、
//     scope_id、updated_by。
//   - 加密元数据:key_version(信封密钥代次,可助攻者定位密钥轮换状态)整列不投影。
//
// setting_value 为任意 jsonb:非隐藏行原样(verbatim)携带其 JSON 值;隐藏行携带 JSON
// null。字符串值原样透传、绝不 Number() 化。
type SystemSetting struct {
	ScopeType     string          `json:"scope_type"`
	SettingKey    string          `json:"setting_key"`
	IsEncrypted   bool            `json:"is_encrypted"`
	ValueWithheld bool            `json:"value_withheld"`
	SettingValue  json.RawMessage `json:"setting_value"`
	Version       int64           `json:"version"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// systemSettingCursor 是系统配置台账列表的稳定 keyset 游标位置,由内部 id(uuid_v7,
// 主键)构成。配置天然按落库时间访问,故用主键 id 作单列 keyset 并**降序**(最新优先);
// id 仅活在不透明游标内部,绝不作为响应字段暴露。present 为 false 表示"从最新一条开始"。
type systemSettingCursor struct {
	present bool
	id      string
}

// systemSettingRow 把一条只读系统配置投影与其不透明游标令牌配对,仅在包内流转。
// 借此使 SystemSetting 保持纯白名单(不含任何内部 id 字段)。
type systemSettingRow struct {
	entry  SystemSetting
	cursor string
}

// SystemSettingRepository 是只读全局系统配置台账的仓储边界。方法为只读:它不直读
// 原始表,而是经 app 池调用 SECURITY DEFINER 函数(migrations/000066),由该函数在 SQL
// 内完成 is_encrypted 值遮罩。配置是全局平台数据(无面向租户的公共寻址维度),scope 仅用于
// 承载可信标记与执行上下限校验,SQL 内不施加 merchant 过滤(授权由服务层的 setting.read +
// PlatformAllowed 断言完成)。
type SystemSettingRepository interface {
	ListSystemSettings(
		ctx context.Context,
		scope AuthorizationScope,
		cursor systemSettingCursor,
		fetchLimit int,
	) ([]systemSettingRow, error)
}

// AdminSystemSettingReader 是系统配置台账只读 HTTP 处理器所依赖的窄边界。
type AdminSystemSettingReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[SystemSetting], error)
}

// AdminSystemSettingService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 SystemSettingRepository。调用方
// 自行拥有 context 截止时间;本服务从不新建或延长它。
type AdminSystemSettingService struct {
	repository SystemSettingRepository
}

func NewAdminSystemSettingService(
	repository SystemSettingRepository,
) (*AdminSystemSettingService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminSystemSettingService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)分页列出
// 全局系统配置台账。游标为不透明令牌(见 encodeSystemSettingCursor)。
func (service *AdminSystemSettingService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[SystemSetting], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[SystemSetting]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[SystemSetting]{}, err
	}
	limit, err := normalizeListOptions(options, validSystemSettingCursor)
	if err != nil {
		return Page[SystemSetting]{}, err
	}
	cursor, err := decodeSystemSettingCursorOptional(options.After)
	if err != nil {
		return Page[SystemSetting]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[SystemSetting]{}, err
	}
	// 全局平台配置数据只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的授予
	// fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而泄露全站系统
	// 配置台账。
	if !scope.PlatformAllowed {
		return Page[SystemSetting]{}, ErrForbidden
	}
	rows, err := service.repository.ListSystemSettings(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[SystemSetting]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validSystemSetting(row.entry) {
			return Page[SystemSetting]{}, ErrUnavailable
		}
	}
	return systemSettingPage(rows, limit), nil
}

func systemSettingPage(
	rows []systemSettingRow,
	limit int,
) Page[SystemSetting] {
	page := Page[SystemSetting]{
		Items: make([]SystemSetting, 0, min(len(rows), limit)),
	}
	for index, row := range rows {
		if index == limit {
			break
		}
		page.Items = append(page.Items, row.entry)
	}
	if len(rows) > limit && len(page.Items) > 0 {
		page.NextCursor = rows[limit-1].cursor
	}
	return page
}

// encodeSystemSettingCursor 把最后一条返回行的 keyset 位置(内部 id)编码为 base64url
// 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码即可还原其中的
// 内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源身份。本端点刻意不
// 提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeSystemSettingCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeSystemSettingCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeSystemSettingCursorOptional(
	token string,
) (systemSettingCursor, error) {
	if token == "" {
		return systemSettingCursor{}, nil
	}
	return decodeSystemSettingCursor(token)
}

// decodeSystemSettingCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态非法一律
// ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeSystemSettingCursor(
	token string,
) (systemSettingCursor, error) {
	if token == "" || len(token) > 128 {
		return systemSettingCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return systemSettingCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return systemSettingCursor{}, ErrInvalidRequest
	}
	return systemSettingCursor{present: true, id: id}, nil
}

// validSystemSettingCursor 是 normalizeListOptions 使用的游标格式校验器。
func validSystemSettingCursor(value string) bool {
	_, err := decodeSystemSettingCursor(value)
	return err == nil
}

// systemSettingValueIsNull 判定一个 jsonb 值的传输字节是否为 JSON null(或空)。用于纵深
// 防御断言:被隐藏的值必须是 null,绝不携带任何密文 / 明文字节。
func systemSettingValueIsNull(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || string(trimmed) == "null"
}

// validSystemSetting 仅断言由数据库 CHECK 约束背书或形态可确定的不变量,避免对合法但少见
// 的数据误判为 503;并在 Go 边界**再次**强制机密不变量(纵深防御,SQL 已强制):
//   - scope_type ∈ {PLATFORM, MERCHANT, STORE}(ck_system_settings_scope 背书);
//   - setting_key 为 1..128 有界文本(varchar(128));
//   - version >= 1(ck_system_settings_version 背书);
//   - updated_at(NOT NULL)非零;
//   - is_encrypted=true 的行**必然**被标记为 value_withheld;
//   - 任何 value_withheld 的行,其 setting_value **必须**是 JSON null(绝不携带密文 /
//     明文值字节)。
//
// 后两条使"加密值在任何代码路径下都不可能被返回"在 Go 边界可测、可断言:任一违反即
// fail-closed 为 ErrUnavailable。
func validSystemSetting(item SystemSetting) bool {
	if !validStatus(item.ScopeType, "PLATFORM", "MERCHANT", "STORE") {
		return false
	}
	if !validBoundedText(item.SettingKey, 1, 128) {
		return false
	}
	if item.Version < 1 {
		return false
	}
	if item.UpdatedAt.IsZero() {
		return false
	}
	if item.IsEncrypted && !item.ValueWithheld {
		return false
	}
	if item.ValueWithheld && !systemSettingValueIsNull(item.SettingValue) {
		return false
	}
	return true
}

var _ AdminSystemSettingReader = (*AdminSystemSettingService)(nil)
