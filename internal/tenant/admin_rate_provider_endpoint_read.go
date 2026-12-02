package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// RateProviderEndpoint 仅包含面向管理员的公共、非密受信汇率来源端点配置字段。
// 端点（pricing.rate_provider_endpoints）是**平台级全局配置**——它把某个受信来源
// （rate provider）绑定到一个具体的取数端点（HTTPS_JSON 外部行情端点，或
// INTERNAL_FIXED 平台内部固定报价），并携带该端点的网络定位、鉴权方案、超时/体积/
// 重定向等执行护栏。这些是平台运营者配置"如何从该来源取数"的设置项，故其读授权归属
// setting.read（见 admin_currency_read.go 的 permissionSettingRead），与受信来源
// （admin_rate_source_read.go）/ 币种 / 链上资产同属"平台引用/配置表"一类。
//
// 内部数据库标识与派生/密材料一律排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 取出用于构造不透明游标，绝不进入响应）、
//     provider_id（改以关联的公共 provider_code 暴露）。
//   - 密列：credential_secret_ref（凭证引用）、credential_fingerprint_sha256
//     （凭证指纹）、tls_spki_sha256（TLS SPKI 钉扎）——这些列**根本未授权**给
//     w2cpay_readonly（列级授权见 migrations/000024:2200-2219，白名单不含任一密列），
//     绝不 SELECT / 投影。
//   - public_metadata：虽命名为 public，但同样未授权给 w2cpay_readonly，绝不引用。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何内部标识或密字段，
// 仓储层也从不 SELECT 这些列，双重保证不泄露。受信来源经 INNER JOIN
// pricing.rate_providers 暴露其公共 provider_code（FK provider_id NOT NULL、
// ON DELETE RESTRICT，故关联行必存在）。
//
// host / base_path 仅 HTTPS_JSON 端点非空（INTERNAL_FIXED 三者皆 NULL，见 DDL CHECK
// ck_rate_provider_endpoints_network），以 COALESCE(...,'') 取出、omitempty 省略。
// port 为可空整数：HTTPS_JSON 恒为 443、INTERNAL_FIXED 为 NULL，以 COALESCE(...,0)
// 折叠为整数（INTERNAL_FIXED → 0），故其零值语义即"该端点无网络端口"。
type RateProviderEndpoint struct {
	ProviderCode     string    `json:"provider_code"`
	EndpointCode     string    `json:"endpoint_code"`
	EndpointKind     string    `json:"endpoint_kind"`
	Host             string    `json:"host,omitempty"`
	Port             int       `json:"port"`
	BasePath         string    `json:"base_path,omitempty"`
	AuthScheme       string    `json:"auth_scheme"`
	ConnectTimeoutMs int       `json:"connect_timeout_ms"`
	RequestTimeoutMs int       `json:"request_timeout_ms"`
	MaxResponseBytes int       `json:"max_response_bytes"`
	MaxRedirects     int       `json:"max_redirects"`
	Status           string    `json:"status"`
	StatusReasonCode string    `json:"status_reason_code,omitempty"`
	ConfigVersion    int       `json:"config_version"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	StatusChangedAt  time.Time `json:"status_changed_at"`
}

// rateProviderEndpointCursor 是端点列表的稳定 keyset 游标位置，由内部 id（uuid_v7，
// 时间单调、唯一）构成。端点的唯一自然键是复合二元组 (provider_id, endpoint_code)
// ——其中 provider_id 为内部 UUID，绝不应暴露，且 endpoint_code 仅在单个 provider
// 内唯一（DDL 唯一约束 uq_rate_provider_endpoints_code）、跨 provider 不唯一，故不能
// 作全表游标；因此本端点改用内部 id 作为单列 keyset（照 rate_pair / chain_asset 端点
// 同一实践）：id 仅活在不透明游标内部，绝不作为响应字段暴露。present 为 false 表示
// "从第一条开始"。
type rateProviderEndpointCursor struct {
	present bool
	id      string
}

// rateProviderEndpointRow 把一条只读端点投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 RateProviderEndpoint 保持纯白名单（不含任何内部 id 字段）。
type rateProviderEndpointRow struct {
	entry  RateProviderEndpoint
	cursor string
}

// RateProviderEndpointRepository 是只读受信来源端点配置的仓储边界。方法为只读
// SELECT。端点是全局引用/配置数据（无 merchant 维度），scope 仅用于承载可信标记与
// 执行上下限校验，SQL 内不施加 merchant 过滤（授权由服务层的 setting.read +
// PlatformAllowed 断言完成）。
type RateProviderEndpointRepository interface {
	ListRateProviderEndpoints(
		ctx context.Context,
		scope AuthorizationScope,
		cursor rateProviderEndpointCursor,
		fetchLimit int,
	) ([]rateProviderEndpointRow, error)
}

// AdminRateProviderEndpointReader 是端点只读 HTTP 处理器所依赖的窄边界。
type AdminRateProviderEndpointReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[RateProviderEndpoint], error)
}

// AdminRateProviderEndpointService 从 Authorization 中精确提取一个 setting.read
// 权限范围，断言其为平台范围后，只把已授权的只读请求委派给
// RateProviderEndpointRepository。调用方自行拥有 context 截止时间；本服务从不新建或
// 延长它。
type AdminRateProviderEndpointService struct {
	repository RateProviderEndpointRepository
}

func NewAdminRateProviderEndpointService(
	repository RateProviderEndpointRepository,
) (*AdminRateProviderEndpointService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRateProviderEndpointService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标（内部 id 升序）分页列出受信
// 来源端点配置。游标为不透明令牌（见 encodeRateProviderEndpointCursor）。
func (service *AdminRateProviderEndpointService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[RateProviderEndpoint], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[RateProviderEndpoint]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[RateProviderEndpoint]{}, err
	}
	limit, err := normalizeListOptions(options, validRateProviderEndpointCursor)
	if err != nil {
		return Page[RateProviderEndpoint]{}, err
	}
	cursor, err := decodeRateProviderEndpointCursorOptional(options.After)
	if err != nil {
		return Page[RateProviderEndpoint]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[RateProviderEndpoint]{}, err
	}
	// 全局平台配置数据只应由平台范围的 setting.read 读取：对任何仅 merchant 范围的
	// 授予 fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而
	// 泄露全站受信来源端点/网络定位/鉴权方案配置。
	if !scope.PlatformAllowed {
		return Page[RateProviderEndpoint]{}, ErrForbidden
	}
	rows, err := service.repository.ListRateProviderEndpoints(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[RateProviderEndpoint]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validRateProviderEndpoint(row.entry) {
			return Page[RateProviderEndpoint]{}, ErrUnavailable
		}
	}
	return rateProviderEndpointPage(rows, limit), nil
}

func rateProviderEndpointPage(rows []rateProviderEndpointRow, limit int) Page[RateProviderEndpoint] {
	page := Page[RateProviderEndpoint]{Items: make([]RateProviderEndpoint, 0, min(len(rows), limit))}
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

// encodeRateProviderEndpointCursor 把最后一条返回行的 keyset 位置（内部 id）编码为
// base64url 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密边界：
// base64url 可逆，客户端解码即可还原其中的内部 id，故客户端必须把它当作不透明串处理，
// 不得据此推断或复用任何资源身份。在游标中内嵌该 keyset id 属于标准 keyset 分页实践
// ——本端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为响应字段暴露，故编码此
// 位置不引入任何新的可寻址性或身份暴露面。
func encodeRateProviderEndpointCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeRateProviderEndpointCursorOptional 允许空游标（present=false，表示从第一条
// 开始）。
func decodeRateProviderEndpointCursorOptional(token string) (rateProviderEndpointCursor, error) {
	if token == "" {
		return rateProviderEndpointCursor{}, nil
	}
	return decodeRateProviderEndpointCursor(token)
}

// decodeRateProviderEndpointCursor 解析并严格校验不透明游标令牌，还原内部 id。任何
// 形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeRateProviderEndpointCursor(token string) (rateProviderEndpointCursor, error) {
	if token == "" || len(token) > 128 {
		return rateProviderEndpointCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return rateProviderEndpointCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return rateProviderEndpointCursor{}, ErrInvalidRequest
	}
	return rateProviderEndpointCursor{present: true, id: id}, nil
}

// validRateProviderEndpointCursor 是 normalizeListOptions 使用的游标格式校验器。
func validRateProviderEndpointCursor(value string) bool {
	_, err := decodeRateProviderEndpointCursor(value)
	return err == nil
}

// validRateProviderEndpoint 只断言由数据库约束背书或形态可确定的不变量，避免对合法
// 数据误判为 503。枚举（endpoint_kind / auth_scheme / status）、执行护栏数值区间、
// config_version 下界、endpoint_code / provider_code 的大写形态、两种 endpoint_kind
// 互斥的网络布局、status ⇔ reason 交叉不变量，均由 pricing.rate_provider_endpoints 与
// pricing.rate_providers 的 DDL CHECK 背书（见 migrations/000024，CREATE 约
// 000024:327-448），故断言安全。provider_code / endpoint_code 复用
// validRateSourceCode（两者与 ck_rate_providers_code / ck_rate_provider_endpoints_code
// 共享同一 ^[A-Z0-9][A-Z0-9_.:-]{1,39}$ 大写形态、长度 2..40）。
func validRateProviderEndpoint(item RateProviderEndpoint) bool {
	if !validRateSourceCode(item.ProviderCode) ||
		!validRateSourceCode(item.EndpointCode) ||
		!validStatus(item.EndpointKind, "HTTPS_JSON", "INTERNAL_FIXED") ||
		!validStatus(item.AuthScheme, "NONE", "API_KEY_HEADER", "BEARER_TOKEN", "HMAC_SHA256") ||
		!validStatus(item.Status, "ACTIVE", "DISABLED", "QUARANTINED") ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	// DDL CHECK ck_rate_provider_endpoints_limits 背书的执行护栏区间。
	if item.ConnectTimeoutMs < 100 || item.ConnectTimeoutMs > 10000 {
		return false
	}
	if item.RequestTimeoutMs < item.ConnectTimeoutMs || item.RequestTimeoutMs > 30000 {
		return false
	}
	if item.MaxResponseBytes < 1024 || item.MaxResponseBytes > 1048576 {
		return false
	}
	if item.MaxRedirects != 0 {
		return false
	}
	// DDL CHECK ck_rate_provider_endpoints_version。
	if item.ConfigVersion < 1 {
		return false
	}
	// DDL CHECK ck_rate_provider_endpoints_network：两种 endpoint_kind 的网络布局
	// 互斥。HTTPS_JSON 必有小写主机名（含点）、port==443、以 '/' 开头的 base_path；
	// INTERNAL_FIXED 三者皆空（host / port / base_path 在库中为 NULL，经 COALESCE
	// 折叠为 "" / 0 / ""）。
	switch item.EndpointKind {
	case "HTTPS_JSON":
		if item.Host == "" ||
			item.Host != strings.ToLower(item.Host) ||
			!validBoundedText(item.Host, 4, 253) ||
			!strings.Contains(item.Host, ".") ||
			item.Port != 443 ||
			item.BasePath == "" ||
			!strings.HasPrefix(item.BasePath, "/") ||
			!validBoundedText(item.BasePath, 1, 512) {
			return false
		}
	case "INTERNAL_FIXED":
		if item.Host != "" || item.Port != 0 || item.BasePath != "" {
			return false
		}
	default:
		return false
	}
	// status ⇔ reason 交叉不变量（ck_rate_provider_endpoints_status）：ACTIVE 必无
	// 原因码；DISABLED/QUARANTINED 必有合法原因码（^[A-Z0-9][A-Z0-9_.:-]{0,63}$，
	// 复用 validRateSourceReasonCode）。
	if item.Status == "ACTIVE" {
		if item.StatusReasonCode != "" {
			return false
		}
	} else if !validRateSourceReasonCode(item.StatusReasonCode) {
		return false
	}
	// status_changed_at 非零且不早于 created_at（更新时间上界由 validRecordTimes
	// 覆盖；此处只对状态变更时刻做下界与非零形态断言，避免创建时 clock_timestamp
	// 微秒序造成的假阴）。
	if item.StatusChangedAt.IsZero() || item.StatusChangedAt.Before(item.CreatedAt) {
		return false
	}
	return true
}

var _ AdminRateProviderEndpointReader = (*AdminRateProviderEndpointService)(nil)
