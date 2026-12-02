package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AmountSuffixPolicy 仅包含面向管理员的公共、非密"每店铺·每结算资产"唯一金额后缀
// 策略字段。它是店铺级的非密配置：披露某笔待支付金额可用的后缀窗口（min/max/step）
// 与软/硬准入上限、当前版本与状态，以便消歧同一名义金额的并发支付。DDL 的表注释
// 明确要求该策略必须可被检视（"no suffix range is hidden in application code"）。
//
// 内部数据库标识一律被排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 形式取出用于构造不透明游标，绝不进入响应）、
//     store_id（改以关联的公共 store_no 暴露）、chain_asset_id（改以关联链上资产的
//     公共 network + asset_code 暴露）。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何内部标识，仓储层
// 也从不 SELECT 这些列，双重保证不泄露。store_no 经 INNER JOIN merchant.stores 暴露，
// network / asset_code 经 INNER JOIN chain.chain_assets 暴露（store_id / chain_asset_id
// 均为 NOT NULL FK，ON DELETE RESTRICT，故关联必命中）。后缀金额为 numeric(78,0)，
// 一律以数据库 numeric 的十进制文本原样返回（SQL 中 ::text 转换），避免精度损失。
type AmountSuffixPolicy struct {
	StoreNo          string    `json:"store_no"`
	Network          string    `json:"network"`
	AssetCode        string    `json:"asset_code"`
	ConfigVersion    int64     `json:"config_version"`
	SuffixMinAtomic  string    `json:"suffix_min_atomic"`
	SuffixMaxAtomic  string    `json:"suffix_max_atomic"`
	SuffixStepAtomic string    `json:"suffix_step_atomic"`
	SoftLimit        int       `json:"soft_limit"`
	HardLimit        int       `json:"hard_limit"`
	Status           string    `json:"status"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// amountSuffixPolicyCursor 是后缀策略列表的稳定 keyset 游标位置，由内部 id
// （uuid_v7，时间单调、唯一）构成。策略的唯一自然键是复合三元组 (store_id,
// chain_asset_id, config_version)，其中含多个内部 UUID——把该三元组编入游标令牌会
// 泄露内部标识且长度不定。故本端点改用内部 id 作为单列 keyset（照 chain-assets /
// audit 端点以内部 id 作单列全序的同一实践）：id 仅活在不透明游标内部，绝不作为
// 响应字段暴露。present 为 false 表示"从第一条开始"。
type amountSuffixPolicyCursor struct {
	present bool
	id      string
}

// amountSuffixPolicyRow 把一条只读后缀策略投影与其不透明游标令牌配对，仅在包内
// 流转。借此使 AmountSuffixPolicy 保持纯白名单（不含任何内部 id 字段）。
type amountSuffixPolicyRow struct {
	entry  AmountSuffixPolicy
	cursor string
}

// AmountSuffixPolicyRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。后缀策略是店铺（商户）维度资源，
// 故 scope 同时承载 Platform 标志与授权 merchant UUID 集合，SQL 内施加 merchant
// 范围谓词。方法为只读 SELECT。
type AmountSuffixPolicyRepository interface {
	ListAmountSuffixPolicies(
		ctx context.Context,
		scope AuthorizationScope,
		cursor amountSuffixPolicyCursor,
		fetchLimit int,
	) ([]amountSuffixPolicyRow, error)
}

// AdminAmountSuffixPolicyReader 是后缀策略只读 HTTP 处理器所依赖的窄边界。
type AdminAmountSuffixPolicyReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[AmountSuffixPolicy], error)
}

// AdminAmountSuffixPolicyService 从 Authorization 中精确提取一个 store.read 权限
// 范围（商户维度：既可能是平台范围，也可能是若干 merchant 范围），只把已授权的
// 只读请求委派给 AmountSuffixPolicyRepository。调用方自行拥有 context 截止时间；
// 本服务从不新建或延长它。
type AdminAmountSuffixPolicyService struct {
	repository AmountSuffixPolicyRepository
}

func NewAdminAmountSuffixPolicyService(
	repository AmountSuffixPolicyRepository,
) (*AdminAmountSuffixPolicyService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminAmountSuffixPolicyService{repository: repository}, nil
}

// List 在 store.read 授权范围内按 keyset 游标（内部 id 升序）分页列出后缀策略。
// store.read 是商户维度权限：持平台范围者见全量，仅持 merchant 范围者由 SQL 内
// 的 merchant 谓词收窄到授权商户的店铺——与 payment-intent / allocation 只读端点
// 完全同一范式（既传 scope.PlatformAllowed 也传 scope.MerchantIDs 进 SQL，绝不做
// 仅平台的断言）。游标为不透明令牌（见 encodeAmountSuffixPolicyCursor）。
func (service *AdminAmountSuffixPolicyService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[AmountSuffixPolicy], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[AmountSuffixPolicy]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[AmountSuffixPolicy]{}, err
	}
	limit, err := normalizeListOptions(options, validAmountSuffixPolicyCursor)
	if err != nil {
		return Page[AmountSuffixPolicy]{}, err
	}
	cursor, err := decodeAmountSuffixPolicyCursorOptional(options.After)
	if err != nil {
		return Page[AmountSuffixPolicy]{}, err
	}
	scope, err := permissionScope(authorization, permissionStoreRead)
	if err != nil {
		return Page[AmountSuffixPolicy]{}, err
	}
	rows, err := service.repository.ListAmountSuffixPolicies(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[AmountSuffixPolicy]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validAmountSuffixPolicy(row.entry) {
			return Page[AmountSuffixPolicy]{}, ErrUnavailable
		}
	}
	return amountSuffixPolicyPage(rows, limit), nil
}

func amountSuffixPolicyPage(rows []amountSuffixPolicyRow, limit int) Page[AmountSuffixPolicy] {
	page := Page[AmountSuffixPolicy]{
		Items: make([]AmountSuffixPolicy, 0, min(len(rows), limit)),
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

// encodeAmountSuffixPolicyCursor 把最后一条返回行的 keyset 位置（内部 id）编码为
// base64url 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密
// 边界：base64url 可逆，客户端解码即可还原其中的内部 id，故客户端必须把它当作
// 不透明串处理，不得据此推断或复用任何资源身份。在游标中内嵌该 keyset id 属于
// 标准 keyset 分页实践——本端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为
// 响应字段暴露，故编码此位置不引入任何新的可寻址性或身份暴露面。
func encodeAmountSuffixPolicyCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeAmountSuffixPolicyCursorOptional 允许空游标（present=false，表示从第一条
// 开始）。
func decodeAmountSuffixPolicyCursorOptional(token string) (amountSuffixPolicyCursor, error) {
	if token == "" {
		return amountSuffixPolicyCursor{}, nil
	}
	return decodeAmountSuffixPolicyCursor(token)
}

// decodeAmountSuffixPolicyCursor 解析并严格校验不透明游标令牌，还原内部 id。任何
// 形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeAmountSuffixPolicyCursor(token string) (amountSuffixPolicyCursor, error) {
	if token == "" || len(token) > 128 {
		return amountSuffixPolicyCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return amountSuffixPolicyCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return amountSuffixPolicyCursor{}, ErrInvalidRequest
	}
	return amountSuffixPolicyCursor{present: true, id: id}, nil
}

// validAmountSuffixPolicyCursor 是 normalizeListOptions 使用的游标格式校验器。
func validAmountSuffixPolicyCursor(value string) bool {
	_, err := decodeAmountSuffixPolicyCursor(value)
	return err == nil
}

// validAmountSuffixPolicy 只断言由数据库约束背书或形态可确定的不变量，避免对合法
// 数据误判为 503。status 枚举与 config_version 下界由 DDL CHECK 背书；后缀金额来自
// numeric(78,0)::text，仅做十进制文本形态校验；network / asset_code 来自 chain
// _assets（DDL CHECK 大写）；soft/hard limit 仅断言非负（DDL 另有 >=1 与 hard>=soft
// 约束，此处刻意宽松以免对合法数据误判）。
func validAmountSuffixPolicy(item AmountSuffixPolicy) bool {
	if !validateStoreNo(item.StoreNo) ||
		!validBoundedText(item.Network, 1, 20) ||
		!validBoundedText(item.AssetCode, 1, 20) ||
		item.ConfigVersion < 1 ||
		!validAmountText(item.SuffixMinAtomic) ||
		!validAmountText(item.SuffixMaxAtomic) ||
		!validAmountText(item.SuffixStepAtomic) ||
		item.SoftLimit < 0 ||
		item.HardLimit < 0 ||
		!validStatus(item.Status, "ACTIVE", "DISABLED") ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	// DDL CHECK 背书 chain_assets 的 network / asset_code 为大写。
	if item.Network != strings.ToUpper(item.Network) ||
		item.AssetCode != strings.ToUpper(item.AssetCode) {
		return false
	}
	return true
}

var _ AdminAmountSuffixPolicyReader = (*AdminAmountSuffixPolicyService)(nil)
