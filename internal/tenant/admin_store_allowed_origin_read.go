package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// StoreAllowedOrigin 仅包含面向管理员的公共、非密"店铺 checkout 跨域来源白名单"
// 字段。它是店铺级的非密安全配置：披露某店铺允许发起 checkout 的跨域来源
// （scheme + host + port）及其审核状态与验证时刻，以便运营检视一个店铺当前放行了
// 哪些前端来源、各来源是否已通过验证。
//
// 内部数据库标识一律被排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 形式取出用于构造不透明游标，绝不进入响应）、
//     store_id（改以关联的公共 store_no 暴露）。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何内部标识，仓储层
// 也从不 SELECT 这些列，双重保证不泄露。store_no 经 INNER JOIN merchant.stores 暴露
// （store_id 为 NOT NULL FK，ON DELETE RESTRICT，故关联必命中）。verified_at 为可空
// timestamptz（尚未验证 → NULL → *time.Time nil，omitempty 省略）；created_at 为
// NOT NULL。
type StoreAllowedOrigin struct {
	StoreNo    string     `json:"store_no"`
	Scheme     string     `json:"scheme"`
	Host       string     `json:"host"`
	Port       int32      `json:"port"`
	Status     string     `json:"status"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// storeAllowedOriginCursor 是来源白名单列表的稳定 keyset 游标位置，由内部 id
// （uuid_v7，时间单调、唯一）构成。该表的唯一自然键是复合四元组 (store_id, scheme,
// host, port)，其中含内部 UUID 且长度不定——把该四元组编入游标令牌会泄露内部标识且
// 长度不定。故本端点改用内部 id 作为单列 keyset（照 amount-suffix-policies /
// chain-assets / audit 端点以内部 id 作单列全序的同一实践）：id 仅活在不透明游标内部，
// 绝不作为响应字段暴露。present 为 false 表示"从第一条开始"。
type storeAllowedOriginCursor struct {
	present bool
	id      string
}

// storeAllowedOriginRow 把一条只读来源白名单投影与其不透明游标令牌配对，仅在包内
// 流转。借此使 StoreAllowedOrigin 保持纯白名单（不含任何内部 id 字段）。
type storeAllowedOriginRow struct {
	entry  StoreAllowedOrigin
	cursor string
}

// StoreAllowedOriginRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。来源白名单是店铺（商户）维度资源，
// 故 scope 同时承载 Platform 标志与授权 merchant UUID 集合，SQL 内施加 merchant
// 范围谓词。方法为只读 SELECT。
type StoreAllowedOriginRepository interface {
	ListStoreAllowedOrigins(
		ctx context.Context,
		scope AuthorizationScope,
		cursor storeAllowedOriginCursor,
		fetchLimit int,
	) ([]storeAllowedOriginRow, error)
}

// AdminStoreAllowedOriginReader 是来源白名单只读 HTTP 处理器所依赖的窄边界。
type AdminStoreAllowedOriginReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[StoreAllowedOrigin], error)
}

// AdminStoreAllowedOriginService 从 Authorization 中精确提取一个 store.read 权限
// 范围（商户维度：既可能是平台范围，也可能是若干 merchant 范围），只把已授权的
// 只读请求委派给 StoreAllowedOriginRepository。调用方自行拥有 context 截止时间；
// 本服务从不新建或延长它。
type AdminStoreAllowedOriginService struct {
	repository StoreAllowedOriginRepository
}

func NewAdminStoreAllowedOriginService(
	repository StoreAllowedOriginRepository,
) (*AdminStoreAllowedOriginService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminStoreAllowedOriginService{repository: repository}, nil
}

// List 在 store.read 授权范围内按 keyset 游标（内部 id 升序）分页列出来源白名单。
// store.read 是商户维度权限：持平台范围者见全量，仅持 merchant 范围者由 SQL 内
// 的 merchant 谓词收窄到授权商户的店铺——与 amount-suffix-policies / payment-intent /
// allocation 只读端点完全同一范式（既传 scope.PlatformAllowed 也传 scope.MerchantIDs
// 进 SQL，绝不做仅平台的断言）。游标为不透明令牌（见 encodeStoreAllowedOriginCursor）。
func (service *AdminStoreAllowedOriginService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[StoreAllowedOrigin], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[StoreAllowedOrigin]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[StoreAllowedOrigin]{}, err
	}
	limit, err := normalizeListOptions(options, validStoreAllowedOriginCursor)
	if err != nil {
		return Page[StoreAllowedOrigin]{}, err
	}
	cursor, err := decodeStoreAllowedOriginCursorOptional(options.After)
	if err != nil {
		return Page[StoreAllowedOrigin]{}, err
	}
	scope, err := permissionScope(authorization, permissionStoreRead)
	if err != nil {
		return Page[StoreAllowedOrigin]{}, err
	}
	rows, err := service.repository.ListStoreAllowedOrigins(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[StoreAllowedOrigin]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validStoreAllowedOrigin(row.entry) {
			return Page[StoreAllowedOrigin]{}, ErrUnavailable
		}
	}
	return storeAllowedOriginPage(rows, limit), nil
}

func storeAllowedOriginPage(rows []storeAllowedOriginRow, limit int) Page[StoreAllowedOrigin] {
	page := Page[StoreAllowedOrigin]{
		Items: make([]StoreAllowedOrigin, 0, min(len(rows), limit)),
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

// encodeStoreAllowedOriginCursor 把最后一条返回行的 keyset 位置（内部 id）编码为
// base64url 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密
// 边界：base64url 可逆，客户端解码即可还原其中的内部 id，故客户端必须把它当作
// 不透明串处理，不得据此推断或复用任何资源身份。在游标中内嵌该 keyset id 属于
// 标准 keyset 分页实践——本端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为
// 响应字段暴露，故编码此位置不引入任何新的可寻址性或身份暴露面。
func encodeStoreAllowedOriginCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeStoreAllowedOriginCursorOptional 允许空游标（present=false，表示从第一条
// 开始）。
func decodeStoreAllowedOriginCursorOptional(token string) (storeAllowedOriginCursor, error) {
	if token == "" {
		return storeAllowedOriginCursor{}, nil
	}
	return decodeStoreAllowedOriginCursor(token)
}

// decodeStoreAllowedOriginCursor 解析并严格校验不透明游标令牌，还原内部 id。任何
// 形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeStoreAllowedOriginCursor(token string) (storeAllowedOriginCursor, error) {
	if token == "" || len(token) > 128 {
		return storeAllowedOriginCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return storeAllowedOriginCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return storeAllowedOriginCursor{}, ErrInvalidRequest
	}
	return storeAllowedOriginCursor{present: true, id: id}, nil
}

// validStoreAllowedOriginCursor 是 normalizeListOptions 使用的游标格式校验器。
func validStoreAllowedOriginCursor(value string) bool {
	_, err := decodeStoreAllowedOriginCursor(value)
	return err == nil
}

// validStoreAllowedOrigin 只断言由数据库约束背书或形态可确定的不变量，避免对合法
// 数据误判为 503。scheme 由 DDL CHECK ck_store_allowed_origins_scheme 固定为 'https'；
// status 枚举由 ck_store_allowed_origins_status（PENDING/ACTIVE/DISABLED）背书；port
// 由 ck_store_allowed_origins_port（1..65535）背书；host 为 NOT NULL varchar(253)，
// 由 ck_store_allowed_origins_host 背书（lower 且不含 [:/]）；created_at 为 NOT NULL
// （DDL DEFAULT clock_timestamp()），故非零。verified_at 可空，nil 合法（尚未验证）。
func validStoreAllowedOrigin(item StoreAllowedOrigin) bool {
	if !validateStoreNo(item.StoreNo) ||
		!validStatus(item.Scheme, "https") ||
		!validBoundedText(item.Host, 1, 253) ||
		item.Port < 1 ||
		item.Port > 65535 ||
		!validStatus(item.Status, "PENDING", "ACTIVE", "DISABLED") ||
		item.CreatedAt.IsZero() {
		return false
	}
	// DDL CHECK ck_store_allowed_origins_host 背书 host = lower(host) 且不含 ':' / '/'。
	if item.Host != strings.ToLower(item.Host) ||
		strings.ContainsAny(item.Host, ":/") {
		return false
	}
	// verified_at 可空：尚未验证 → NULL → nil，合法；非空时应为真实非零时刻
	// （已扫描的非空 timestamptz 绝不为零值）。
	if item.VerifiedAt != nil && item.VerifiedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminStoreAllowedOriginReader = (*AdminStoreAllowedOriginService)(nil)
