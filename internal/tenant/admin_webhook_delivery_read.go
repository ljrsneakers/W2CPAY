package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// WebhookDelivery 仅包含面向管理员的公共、非密**webhook 投递取证**字段。webhook 投递账本
// (webhook.deliveries / webhook.events,migrations/000030)是出站回调的取证台账:对每一笔
// 已物化的发票事件,它记录该事件被投递到哪个 endpoint、投递状态 / 尝试次数 / 最近一次 HTTP
// 状态 / 最近错误码、下一次重试时刻、送达时刻等。它用于运营排查"回调是否发出、发到哪里、
// 为何失败"。它无面向租户的公共寻址维度、属平台级取证数据,读授权归属 setting.read(与币种 /
// 链上资产 / 汇率对 / 报价台账 / 原始观测 / 定价快照 / 对账发现同属"平台引用/配置/取证"一类),
// 并在服务层断言平台范围。
//
// **机密边界**:migrations/000030 对整个 webhook schema `REVOKE ALL FROM PUBLIC`,每张表的
// SELECT 除属主外仅授给 w2cpay_backup(000030:728,灾备);**没有任何 admin 运行时角色**
// (既非 w2cpay_api、也非 w2cpay_readonly)能直读任何 webhook 表,且 w2cpay_readonly 连
// schema webhook 的 USAGE 都不持有。故本端点**不走直接 SELECT**,而是经 app 池调用一个
// SECURITY DEFINER 只读函数 webhook.admin_list_webhook_deliveries_v1(migrations/000062),
// 由该函数以 curated 投影暴露合法取证列,函数内部**排除**原始签名载荷、密钥版本、租约/锁
// 明细、网络 IP 与全部内部 UUID。这与 000058 观测 reader、000060 报价候选 reader、000061
// 对账发现 reader 定的 app-pool-calls-definer 边界一致:app 池只能 EXECUTE 函数,永远不能
// 直读原始表。
//
// 内部数据库标识与未授权载荷一律排除在本传输模型之外:
//   - 内部 UUID:deliveries.id(仅以 ::text 取出用于构造不透明游标,绝不进入响应)、
//     webhook_event_id、endpoint_id、lease_owner;events.id / merchant_id / store_id /
//     invoice_id / source_outbox_event_id。
//   - 签名 / 传输机密:secret_version(轮换状态)、events.payload_json / payload_bytes
//     (原始签名载荷);per-attempt 网络/正文列(resolved_ip / remote_ip /
//     response_body_digest / response_body_truncated)整族不投影 —— 本 reader 是投递级
//     脊柱,非 attempt 级抓包。
//   - 租约 / 锁明细:lease_owner / lease_generation / locked_until(内部 worker 租约机制,
//     其 CHECK 绑定未投影列,投影其子集只会招致误判)。
//   - callback_url_snapshot 以 callback_url 投影:它是商户自己配置的(经 SSRF 校验,
//     000030 ck_webhook_endpoint_host)投递目标 URL,是平台级运营排查"回调发到哪里"的合法
//     且必要的取证,不含任何机密。
//
// 公共业务身份 invoice_no 未落在 webhook 表(表上只有内部 invoice_id 链接),故函数 INNER
// JOIN webhook.events 与 payments.invoices 以暴露 event_no / event_type / invoice_no,使
// 一条投递真正可被运营定位(delivery → event → invoice)。三个链接列均 NOT NULL + ON DELETE
// RESTRICT(000030:105、132-133),内连接绝不丢行或产生重复。
//
// 可空字段(last_http_status / last_error_code / delivered_at)以指针 + omitempty 表达缺失,
// 绝不误判为 503。
type WebhookDelivery struct {
	DeliveryNo            string     `json:"delivery_no"`
	EventNo               string     `json:"event_no"`
	InvoiceNo             string     `json:"invoice_no"`
	EventType             string     `json:"event_type"`
	InvoiceVersion        int64      `json:"invoice_version"`
	EndpointConfigVersion int64      `json:"endpoint_config_version"`
	CallbackURL           string     `json:"callback_url"`
	Status                string     `json:"status"`
	AttemptCount          int        `json:"attempt_count"`
	LastHTTPStatus        *int       `json:"last_http_status,omitempty"`
	LastErrorCode         *string    `json:"last_error_code,omitempty"`
	NextAttemptAt         time.Time  `json:"next_attempt_at"`
	DeliveredAt           *time.Time `json:"delivered_at,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

// webhookDeliveryCursor 是 webhook 投递台账列表的稳定 keyset 游标位置,由内部 id(uuid,
// 主键)构成。投递天然按落库时间访问,故用主键 id 作单列 keyset 并**降序**(最新优先);
// id 仅活在不透明游标内部,绝不作为响应字段暴露。present 为 false 表示"从最新一条开始"。
type webhookDeliveryCursor struct {
	present bool
	id      string
}

// webhookDeliveryRow 把一条只读 webhook 投递投影与其不透明游标令牌配对,仅在包内流转。
// 借此使 WebhookDelivery 保持纯白名单(不含任何内部 id 字段)。
type webhookDeliveryRow struct {
	entry  WebhookDelivery
	cursor string
}

// WebhookDeliveryRepository 是只读全局 webhook 投递台账的仓储边界。方法为只读:它不直读
// 原始表,而是经 app 池调用 SECURITY DEFINER 函数(migrations/000062)。投递是全局取证
// 数据(无面向租户的公共寻址维度),scope 仅用于承载可信标记与执行上下限校验,SQL 内不施加
// merchant 过滤(授权由服务层的 setting.read + PlatformAllowed 断言完成)。
type WebhookDeliveryRepository interface {
	ListWebhookDeliveries(
		ctx context.Context,
		scope AuthorizationScope,
		cursor webhookDeliveryCursor,
		fetchLimit int,
	) ([]webhookDeliveryRow, error)
}

// AdminWebhookDeliveryReader 是 webhook 投递台账只读 HTTP 处理器所依赖的窄边界。
type AdminWebhookDeliveryReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[WebhookDelivery], error)
}

// AdminWebhookDeliveryService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 WebhookDeliveryRepository。调用方
// 自行拥有 context 截止时间;本服务从不新建或延长它。
type AdminWebhookDeliveryService struct {
	repository WebhookDeliveryRepository
}

func NewAdminWebhookDeliveryService(
	repository WebhookDeliveryRepository,
) (*AdminWebhookDeliveryService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminWebhookDeliveryService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)分页列出
// 全局 webhook 投递台账。游标为不透明令牌(见 encodeWebhookDeliveryCursor)。
func (service *AdminWebhookDeliveryService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[WebhookDelivery], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[WebhookDelivery]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[WebhookDelivery]{}, err
	}
	limit, err := normalizeListOptions(options, validWebhookDeliveryCursor)
	if err != nil {
		return Page[WebhookDelivery]{}, err
	}
	cursor, err := decodeWebhookDeliveryCursorOptional(options.After)
	if err != nil {
		return Page[WebhookDelivery]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[WebhookDelivery]{}, err
	}
	// 全局平台取证数据只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的授予
	// fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而泄露全站 webhook
	// 投递台账。
	if !scope.PlatformAllowed {
		return Page[WebhookDelivery]{}, ErrForbidden
	}
	rows, err := service.repository.ListWebhookDeliveries(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[WebhookDelivery]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validWebhookDelivery(row.entry) {
			return Page[WebhookDelivery]{}, ErrUnavailable
		}
	}
	return webhookDeliveryPage(rows, limit), nil
}

func webhookDeliveryPage(
	rows []webhookDeliveryRow,
	limit int,
) Page[WebhookDelivery] {
	page := Page[WebhookDelivery]{
		Items: make([]WebhookDelivery, 0, min(len(rows), limit)),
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

// encodeWebhookDeliveryCursor 把最后一条返回行的 keyset 位置(内部 id)编码为 base64url
// 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码即可还原其中的
// 内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源身份。本端点刻意不
// 提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeWebhookDeliveryCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeWebhookDeliveryCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeWebhookDeliveryCursorOptional(
	token string,
) (webhookDeliveryCursor, error) {
	if token == "" {
		return webhookDeliveryCursor{}, nil
	}
	return decodeWebhookDeliveryCursor(token)
}

// decodeWebhookDeliveryCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态非法一律
// ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeWebhookDeliveryCursor(
	token string,
) (webhookDeliveryCursor, error) {
	if token == "" || len(token) > 128 {
		return webhookDeliveryCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return webhookDeliveryCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return webhookDeliveryCursor{}, ErrInvalidRequest
	}
	return webhookDeliveryCursor{present: true, id: id}, nil
}

// validWebhookDeliveryCursor 是 normalizeListOptions 使用的游标格式校验器。
func validWebhookDeliveryCursor(value string) bool {
	_, err := decodeWebhookDeliveryCursor(value)
	return err == nil
}

// validWebhookDelivery 仅断言由数据库 CHECK 约束背书或形态可确定的不变量,避免对合法但少见
// 的数据误判为 503。所有断言均有 migrations/000030 的 CHECK 背书,且**只使用被投影的列**:
// 凡引用未投影列的 CHECK(ck_delivery_lock 依赖 lease_owner / locked_until)一律不断言。
func validWebhookDelivery(item WebhookDelivery) bool {
	if !validBoundedText(item.DeliveryNo, 1, 40) ||
		!validBoundedText(item.EventNo, 1, 40) ||
		!validBoundedText(item.InvoiceNo, 1, 40) ||
		!validBoundedText(item.EventType, 1, 96) ||
		!validBoundedText(item.CallbackURL, 1, 2048) {
		return false
	}
	// 投递状态枚举(ck_delivery_status 背书)。
	if !validStatus(
		item.Status,
		"PENDING", "PROCESSING", "RETRYING",
		"DELIVERED", "DEAD_LETTER", "DISABLED",
	) {
		return false
	}
	// 版本与计数(CHECK 背书):event.invoice_version >= 1、endpoint_config_version >= 1、
	// attempt_count >= 0。
	if item.InvoiceVersion < 1 ||
		item.EndpointConfigVersion < 1 ||
		item.AttemptCount < 0 {
		return false
	}
	// 可空 last_http_status:存在时须 ∈ [100,599](webhook.deliveries HTTP 范围 CHECK 背书)。
	if item.LastHTTPStatus != nil &&
		(*item.LastHTTPStatus < 100 || *item.LastHTTPStatus > 599) {
		return false
	}
	// 终态(ck_delivery_terminal 背书,delivered_at 与 last_http_status 均已投影):
	// DELIVERED ⇒ delivered_at 非空且 last_http_status ∈ [200,299];
	// 非 DELIVERED ⇒ delivered_at 空(last_http_status 可空可非空,由上面的范围断言兜住)。
	if item.Status == "DELIVERED" {
		if item.DeliveredAt == nil ||
			item.LastHTTPStatus == nil ||
			*item.LastHTTPStatus < 200 || *item.LastHTTPStatus > 299 {
			return false
		}
	} else if item.DeliveredAt != nil {
		return false
	}
	// 可空 last_error_code:存在时须 1..64 有界文本(varchar(64))。
	if item.LastErrorCode != nil &&
		!validBoundedText(*item.LastErrorCode, 1, 64) {
		return false
	}
	// 强制时间戳(NOT NULL 列)非零。
	if item.NextAttemptAt.IsZero() ||
		item.CreatedAt.IsZero() ||
		item.UpdatedAt.IsZero() {
		return false
	}
	// 可空 delivered_at:存在(非 nil)时不得为零值。
	if item.DeliveredAt != nil && item.DeliveredAt.IsZero() {
		return false
	}
	return true
}

var _ AdminWebhookDeliveryReader = (*AdminWebhookDeliveryService)(nil)
