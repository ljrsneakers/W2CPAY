package tenant

import (
	"context"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// permissionSettingRead 是只读平台配置（计价币种 / 受信链上资产）所需的权限。
// 它已在 RBAC 种子中播种（见 migrations/000005_rbac_seed 中的 'setting.read'），
// 因此本能力无需新增任何权限或迁移。
//
// 计价币种（pricing.currencies）与受信链上资产（chain.chain_assets）是**平台级
// 全局引用数据**（无 merchant_id 列，全站共享），按 RBAC 种子设计 setting.% 系列
// 权限为平台专属（000005 把 'setting.%' 排除出 MERCHANT_ADMIN 角色），故本读面
// 复用 setting.read 并在服务层断言 PlatformAllowed——全局配置只应由平台范围主体
// 读取，对任何未来可能出现的 merchant 范围 setting.read 授予 fail-closed。
const permissionSettingRead = "setting.read"

// PricingCurrency 仅包含面向管理员的公共、非密计价币种字段。内部数据库标识（id）
// 与自由 metadata（可能含任意内部键）一律被排除在本传输模型之外。
//
// 与既有只读端点一致：类型定义本身即白名单——结构体根本不含任何敏感字段，仓储层
// 也从不 SELECT 这些列，双重保证不泄露。code 是币种的公共唯一引用（DDL 唯一约束
// uq_currencies_code），既作分页游标也作稳定排序键。
//
// 注意：本 PricingCurrency 是币种注册表的**完整**只读投影，与 types.go 中嵌入
// Merchant/Store 的最小引用类型 Currency{Code,Kind} 刻意分开——后者只表达"某租户
// 的默认计价币种"这一引用，本类型表达"平台支持的某个币种定义"。
type PricingCurrency struct {
	Code                string    `json:"code"`
	Kind                string    `json:"kind"`
	Name                string    `json:"name"`
	Symbol              string    `json:"symbol,omitempty"`
	DisplayDecimals     int       `json:"display_decimals"`
	CalculationDecimals int       `json:"calculation_decimals"`
	Status              string    `json:"status"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// CurrencyRepository 是只读币种注册表的仓储边界。方法为只读 SELECT。币种是全局
// 引用数据（无 merchant 维度），scope 仅用于承载可信标记与执行上下限校验，SQL
// 内不施加 merchant 过滤（授权由服务层的 setting.read + PlatformAllowed 断言完成）。
type CurrencyRepository interface {
	ListCurrencies(
		ctx context.Context,
		scope AuthorizationScope,
		after string,
		fetchLimit int,
	) ([]PricingCurrency, error)
}

// AdminCurrencyReader 是币种只读 HTTP 处理器所依赖的窄边界。
type AdminCurrencyReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[PricingCurrency], error)
}

// AdminCurrencyService 从 Authorization 中精确提取一个 setting.read 权限范围，
// 断言其为平台范围后，只把已授权的只读请求委派给 CurrencyRepository。调用方自行
// 拥有 context 截止时间；本服务从不新建或延长它。
type AdminCurrencyService struct {
	repository CurrencyRepository
}

func NewAdminCurrencyService(
	repository CurrencyRepository,
) (*AdminCurrencyService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminCurrencyService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按游标分页列出计价币种。游标为 code
// （唯一、可作稳定的排他游标），与 merchant_no / invoice_no 的游标约定一致。
func (service *AdminCurrencyService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[PricingCurrency], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[PricingCurrency]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[PricingCurrency]{}, err
	}
	limit, err := normalizeListOptions(options, validPricingCurrencyCode)
	if err != nil {
		return Page[PricingCurrency]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[PricingCurrency]{}, err
	}
	// 全局平台引用数据只应由平台范围的 setting.read 读取：对任何仅 merchant 范围的
	// 授予 fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而
	// 泄露全站币种注册表。
	if !scope.PlatformAllowed {
		return Page[PricingCurrency]{}, ErrForbidden
	}
	items, err := service.repository.ListCurrencies(ctx, scope, options.After, limit+1)
	if err != nil {
		return Page[PricingCurrency]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validPricingCurrency(item) {
			return Page[PricingCurrency]{}, ErrUnavailable
		}
	}
	return pricingCurrencyPage(items, limit), nil
}

func pricingCurrencyPage(items []PricingCurrency, limit int) Page[PricingCurrency] {
	page := Page[PricingCurrency]{
		Items: make([]PricingCurrency, 0, min(len(items), limit)),
	}
	for index, item := range items {
		if index == limit {
			break
		}
		page.Items = append(page.Items, item)
	}
	if len(items) > limit && len(page.Items) > 0 {
		page.NextCursor = page.Items[len(page.Items)-1].Code
	}
	return page
}

// validPricingCurrencyCode 校验币种公共引用码：DDL 约束 code = upper(code) 且
// varchar(20)，本系统币种码为大写字母/数字（如 USD / EUR / USDT / USDC）。它既作
// 分页游标（after）的格式校验，也作为返回项 code 的形态断言。
func validPricingCurrencyCode(value string) bool {
	if len(value) < 1 || len(value) > 20 {
		return false
	}
	for _, character := range []byte(value) {
		if !(character >= 'A' && character <= 'Z') &&
			!(character >= '0' && character <= '9') {
			return false
		}
	}
	return true
}

// validPricingCurrency 仅断言由数据库约束背书或形态可确定的不变量，避免对合法
// 数据误判为 503。枚举（kind / status）与十进制位数范围均由 DDL CHECK 背书，故
// 断言安全；name / symbol 只做形态与边界校验。
func validPricingCurrency(item PricingCurrency) bool {
	if !validPricingCurrencyCode(item.Code) ||
		!validStatus(item.Kind, "FIAT", "CRYPTO") ||
		!validBoundedText(item.Name, 1, 80) ||
		!validStatus(item.Status, "ACTIVE", "DISABLED") ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	if item.Symbol != "" && !validBoundedText(item.Symbol, 1, 16) {
		return false
	}
	if item.DisplayDecimals < 0 || item.DisplayDecimals > 18 {
		return false
	}
	if item.CalculationDecimals < item.DisplayDecimals ||
		item.CalculationDecimals > 18 {
		return false
	}
	return true
}

var _ AdminCurrencyReader = (*AdminCurrencyService)(nil)
