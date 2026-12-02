package tenant

import (
	"context"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// RateSource 仅包含面向管理员的公共、非密受信汇率来源（rate provider）字段。
// 内部数据库标识（id）、自由 public_metadata（虽命名为 public 但仍为自由 jsonb，
// 保持传输模型纯标量、与既有只读端点口径一致）一律排除；provider 端点上的
// 凭证引用 / 指纹 / TLS SPKI 等敏感列本就不在 rate_providers 表上，且其只读
// 授权（000024:2185-2198）根本不含任何密钥列。
//
// rate_providers 是**平台级全局配置**（无 merchant_id 列，全站共享受信来源
// 注册表），故授权复用 setting.read 并断言 PlatformAllowed（与币种 / 链上资产
// 一致）。provider_code 是来源的公共唯一引用（DDL 唯一约束 uq_rate_providers_code），
// 既作分页游标也作稳定排序键。
type RateSource struct {
	ProviderCode     string    `json:"provider_code"`
	DisplayName      string    `json:"display_name"`
	TrustDomain      string    `json:"trust_domain"`
	ProviderType     string    `json:"provider_type"`
	Status           string    `json:"status"`
	StatusReasonCode string    `json:"status_reason_code,omitempty"`
	ConfigVersion    int       `json:"config_version"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	StatusChangedAt  time.Time `json:"status_changed_at"`
}

// RateSourceRepository 是只读受信来源注册表的仓储边界。方法为只读 SELECT。
// rate_providers 是全局配置（无 merchant 维度），scope 仅承载可信标记与执行
// 上下限校验，SQL 内不施加 merchant 过滤（授权由服务层的 setting.read +
// PlatformAllowed 断言完成）。
type RateSourceRepository interface {
	ListRateSources(
		ctx context.Context,
		scope AuthorizationScope,
		after string,
		fetchLimit int,
	) ([]RateSource, error)
}

// AdminRateSourceReader 是受信来源只读 HTTP 处理器所依赖的窄边界。
type AdminRateSourceReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[RateSource], error)
}

// AdminRateSourceService 从 Authorization 中精确提取一个 setting.read 权限范围，
// 断言其为平台范围后，只把已授权的只读请求委派给 RateSourceRepository。调用方
// 自行拥有 context 截止时间；本服务从不新建或延长它。
type AdminRateSourceService struct {
	repository RateSourceRepository
}

func NewAdminRateSourceService(
	repository RateSourceRepository,
) (*AdminRateSourceService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRateSourceService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按游标分页列出受信汇率来源。游标为
// provider_code（唯一、可作稳定的排他游标）。
func (service *AdminRateSourceService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[RateSource], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[RateSource]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[RateSource]{}, err
	}
	limit, err := normalizeListOptions(options, validRateSourceCode)
	if err != nil {
		return Page[RateSource]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[RateSource]{}, err
	}
	// 全局平台配置只应由平台范围的 setting.read 读取：对任何仅 merchant 范围的
	// 授予 fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而
	// 泄露全站受信来源注册表。
	if !scope.PlatformAllowed {
		return Page[RateSource]{}, ErrForbidden
	}
	items, err := service.repository.ListRateSources(ctx, scope, options.After, limit+1)
	if err != nil {
		return Page[RateSource]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validRateSource(item) {
			return Page[RateSource]{}, ErrUnavailable
		}
	}
	return rateSourcePage(items, limit), nil
}

func rateSourcePage(items []RateSource, limit int) Page[RateSource] {
	page := Page[RateSource]{
		Items: make([]RateSource, 0, min(len(items), limit)),
	}
	for index, item := range items {
		if index == limit {
			break
		}
		page.Items = append(page.Items, item)
	}
	if len(items) > limit && len(page.Items) > 0 {
		page.NextCursor = page.Items[len(page.Items)-1].ProviderCode
	}
	return page
}

// validRateSourceCode 校验受信来源公共引用码：DDL 约束 ck_rate_providers_code
// 要求 provider_code = upper(btrim(...)) 且匹配 ^[A-Z0-9][A-Z0-9_.:-]{1,39}$。
// 它既作分页游标（after）的格式校验，也作为返回项 provider_code 的形态断言。
func validRateSourceCode(value string) bool {
	if len(value) < 2 || len(value) > 40 {
		return false
	}
	for index, character := range []byte(value) {
		isAlnum := (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9')
		if index == 0 {
			if !isAlnum {
				return false
			}
			continue
		}
		if !isAlnum &&
			character != '_' &&
			character != '.' &&
			character != ':' &&
			character != '-' {
			return false
		}
	}
	return true
}

// validRateSourceReasonCode 校验状态原因码：DDL ck_rate_providers_status 要求
// 非 ACTIVE 状态的原因码匹配 ^[A-Z0-9][A-Z0-9_.:-]{0,63}$（长度 1..64）。
func validRateSourceReasonCode(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for index, character := range []byte(value) {
		isAlnum := (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9')
		if index == 0 {
			if !isAlnum {
				return false
			}
			continue
		}
		if !isAlnum &&
			character != '_' &&
			character != '.' &&
			character != ':' &&
			character != '-' {
			return false
		}
	}
	return true
}

// validRateSource 仅断言由数据库约束背书或形态可确定的不变量，避免对合法数据
// 误判为 503。枚举（provider_type / status）由 DDL CHECK 背书；trust_domain 只做
// 小写 + 边界 + 含点形态校验；status 与 status_reason_code 的交叉不变量
// （ACTIVE ⇔ 原因码为空）由 ck_rate_providers_status 背书。
func validRateSource(item RateSource) bool {
	if !validRateSourceCode(item.ProviderCode) ||
		!validBoundedText(item.DisplayName, 1, 120) ||
		!validTrustDomain(item.TrustDomain) ||
		!validStatus(item.ProviderType, "MARKET_API", "MANUAL_FIXED") ||
		!validStatus(item.Status, "ACTIVE", "DISABLED", "QUARANTINED") ||
		item.ConfigVersion < 1 ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	// status ⇔ reason 交叉不变量：ACTIVE 必无原因码；DISABLED/QUARANTINED 必有
	// 合法原因码。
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

// validTrustDomain 校验受信域：DDL ck_rate_providers_trust_domain 要求
// lower(btrim(...))、长度 4..120、含点、无连续点、匹配主机名形态。此处做小写 +
// 边界 + 含点 + 无 ".." + 首尾为字母数字的形态断言（DB CHECK 为权威，本断言只
// 防御明显畸形数据）。
func validTrustDomain(value string) bool {
	if len(value) < 4 || len(value) > 120 {
		return false
	}
	if value[0] == '.' || value[len(value)-1] == '.' ||
		value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	hasDot := false
	for index := 0; index < len(value); index++ {
		character := value[index]
		switch {
		case character >= 'a' && character <= 'z':
		case character >= '0' && character <= '9':
		case character == '-':
		case character == '.':
			hasDot = true
			if index+1 < len(value) && value[index+1] == '.' {
				return false // 连续点
			}
		default:
			return false // 含大写或非法字符
		}
	}
	return hasDot
}

var _ AdminRateSourceReader = (*AdminRateSourceService)(nil)
