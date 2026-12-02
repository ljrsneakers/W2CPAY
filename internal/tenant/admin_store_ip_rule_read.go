package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// StoreIPRule 仅包含面向管理员的公共、非密"每店铺 API 调用来源 IP 允许规则"字段。
// 它是店铺级的非密网络访问控制配置：披露某店铺允许发起 API 调用的来源网段
// （CIDR）、动作与可选描述，以便运营检视店铺当前的 IP 允许清单。
//
// 内部数据库标识一律被排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 形式取出用于构造不透明游标，绝不进入响应）、
//     store_id（改以关联的公共 store_no 暴露）。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何内部标识，仓储层
// 也从不 SELECT 这些列，双重保证不泄露。store_no 经 INNER JOIN merchant.stores 暴露
// （store_id 为 NOT NULL FK，ON DELETE RESTRICT，故关联必命中）。cidr 为 PostgreSQL
// cidr 类型，一律以数据库 cidr 的规范文本原样返回（SQL 中 ::text 转换），如
// "203.0.113.0/24"。
type StoreIPRule struct {
	StoreNo     string    `json:"store_no"`
	CIDR        string    `json:"cidr"`
	Action      string    `json:"action"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// storeIPRuleCursor 是 IP 规则列表的稳定 keyset 游标位置，由内部 id（uuid_v7，
// 时间单调、唯一）构成。规则的唯一自然键是复合二元组 (store_id, cidr)，其中含
// 内部 UUID（store_id）——把该二元组编入游标令牌会泄露内部标识且长度不定。故本
// 端点改用内部 id 作为单列 keyset（照 chain-assets / audit 端点以内部 id 作单列全序
// 的同一实践）：id 仅活在不透明游标内部，绝不作为响应字段暴露。present 为 false
// 表示"从第一条开始"。
type storeIPRuleCursor struct {
	present bool
	id      string
}

// storeIPRuleRow 把一条只读 IP 规则投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 StoreIPRule 保持纯白名单（不含任何内部 id 字段）。
type storeIPRuleRow struct {
	entry  StoreIPRule
	cursor string
}

// StoreIPRuleRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，绝不先
// 加载未受范围约束的资源再在应用层过滤。IP 规则是店铺（商户）维度资源，故 scope
// 同时承载 Platform 标志与授权 merchant UUID 集合，SQL 内施加 merchant 范围谓词。
// 方法为只读 SELECT。
type StoreIPRuleRepository interface {
	ListStoreIPRules(
		ctx context.Context,
		scope AuthorizationScope,
		cursor storeIPRuleCursor,
		fetchLimit int,
	) ([]storeIPRuleRow, error)
}

// AdminStoreIPRuleReader 是 IP 规则只读 HTTP 处理器所依赖的窄边界。
type AdminStoreIPRuleReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[StoreIPRule], error)
}

// AdminStoreIPRuleService 从 Authorization 中精确提取一个 store.read 权限范围
// （商户维度：既可能是平台范围，也可能是若干 merchant 范围），只把已授权的只读
// 请求委派给 StoreIPRuleRepository。调用方自行拥有 context 截止时间；本服务从不
// 新建或延长它。
type AdminStoreIPRuleService struct {
	repository StoreIPRuleRepository
}

func NewAdminStoreIPRuleService(
	repository StoreIPRuleRepository,
) (*AdminStoreIPRuleService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminStoreIPRuleService{repository: repository}, nil
}

// List 在 store.read 授权范围内按 keyset 游标（内部 id 升序）分页列出 IP 规则。
// store.read 是商户维度权限：持平台范围者见全量，仅持 merchant 范围者由 SQL 内
// 的 merchant 谓词收窄到授权商户的店铺——与 payment-intent / allocation 只读端点
// 完全同一范式（既传 scope.PlatformAllowed 也传 scope.MerchantIDs 进 SQL，绝不做
// 仅平台的断言）。游标为不透明令牌（见 encodeStoreIPRuleCursor）。
func (service *AdminStoreIPRuleService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[StoreIPRule], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[StoreIPRule]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[StoreIPRule]{}, err
	}
	limit, err := normalizeListOptions(options, validStoreIPRuleCursor)
	if err != nil {
		return Page[StoreIPRule]{}, err
	}
	cursor, err := decodeStoreIPRuleCursorOptional(options.After)
	if err != nil {
		return Page[StoreIPRule]{}, err
	}
	scope, err := permissionScope(authorization, permissionStoreRead)
	if err != nil {
		return Page[StoreIPRule]{}, err
	}
	rows, err := service.repository.ListStoreIPRules(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[StoreIPRule]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validStoreIPRule(row.entry) {
			return Page[StoreIPRule]{}, ErrUnavailable
		}
	}
	return storeIPRulePage(rows, limit), nil
}

func storeIPRulePage(rows []storeIPRuleRow, limit int) Page[StoreIPRule] {
	page := Page[StoreIPRule]{
		Items: make([]StoreIPRule, 0, min(len(rows), limit)),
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

// encodeStoreIPRuleCursor 把最后一条返回行的 keyset 位置（内部 id）编码为 base64url
// 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密边界：base64url
// 可逆，客户端解码即可还原其中的内部 id，故客户端必须把它当作不透明串处理，不得
// 据此推断或复用任何资源身份。在游标中内嵌该 keyset id 属于标准 keyset 分页实践——
// 本端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为响应字段暴露，故编码此
// 位置不引入任何新的可寻址性或身份暴露面。
func encodeStoreIPRuleCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeStoreIPRuleCursorOptional 允许空游标（present=false，表示从第一条开始）。
func decodeStoreIPRuleCursorOptional(token string) (storeIPRuleCursor, error) {
	if token == "" {
		return storeIPRuleCursor{}, nil
	}
	return decodeStoreIPRuleCursor(token)
}

// decodeStoreIPRuleCursor 解析并严格校验不透明游标令牌，还原内部 id。任何形态非法
// 一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeStoreIPRuleCursor(token string) (storeIPRuleCursor, error) {
	if token == "" || len(token) > 128 {
		return storeIPRuleCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return storeIPRuleCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return storeIPRuleCursor{}, ErrInvalidRequest
	}
	return storeIPRuleCursor{present: true, id: id}, nil
}

// validStoreIPRuleCursor 是 normalizeListOptions 使用的游标格式校验器。
func validStoreIPRuleCursor(value string) bool {
	_, err := decodeStoreIPRuleCursor(value)
	return err == nil
}

// validStoreIPRule 只断言由数据库约束背书或形态可确定的不变量，避免对合法数据误判
// 为 503。action 枚举由 DDL CHECK 背书（action = 'ALLOW'）；cidr 来自 PostgreSQL cidr
// 类型的规范文本，仅做宽松的边界文本形态校验（长度 1..64）；description 为
// varchar(255) NOT NULL DEFAULT，允许空串故下界取 0；本表仅有 created_at（无
// updated_at），故仅断言其非零。
func validStoreIPRule(item StoreIPRule) bool {
	return validateStoreNo(item.StoreNo) &&
		validBoundedText(item.CIDR, 1, 64) &&
		validStatus(item.Action, "ALLOW") &&
		validBoundedText(item.Description, 0, 255) &&
		!item.CreatedAt.IsZero()
}

var _ AdminStoreIPRuleReader = (*AdminStoreIPRuleService)(nil)
