package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// WebhookDeliveryAttempt 仅包含面向管理员的公共、非密**webhook 投递尝试(attempt 级)取证**
// 字段。webhook.delivery_attempts(migrations/000030:187-247)记录出站回调分发器的**逐次尝试**
// 时间线:对每一笔投递,每一次单独的 HTTP 尝试及其结局(outcome)、实际连接到的解析 IP /
// 远端 IP、HTTP 状态、响应正文的 sha256 摘要、分发错误码、尝试耗时,以及开始 / 完成 / 下次
// 重试时刻。000062 reader 是**投递级脊柱**(每投递一行:状态 / 尝试计数 / 最近状态·错误),
// 而本 reader 是**尝试级下钻**——回答"第 3 次尝试连到了哪个 IP、拿到什么状态、因何失败、
// 何时重试"的近抓包级取证。它无面向租户的公共寻址维度、属平台级取证数据,读授权归属
// setting.read,并在服务层断言平台范围。
//
// **机密边界**:与全部 webhook 表一致,delivery_attempts 处在整 schema `REVOKE ALL FROM
// PUBLIC` 之下,其 SELECT 除属主外仅授给 w2cpay_backup(000030:728,灾备);**没有任何 admin
// 运行时角色**(既非 w2cpay_api、也非 w2cpay_readonly)能直读它,且 w2cpay_readonly 连
// schema webhook 的 USAGE 都不持有。故本端点**不走直接 SELECT**,而是经 app 池调用 SECURITY
// DEFINER 只读函数 webhook.admin_list_webhook_delivery_attempts_v1(migrations/000063),由该
// 函数以 curated 投影暴露合法取证列。这与 000058 / 000060 / 000061 / 000062 定的
// app-pool-calls-definer 边界一致:app 池只能 EXECUTE 函数,永远不能直读原始表。
//
// 内部数据库标识与未授权载荷一律排除在本传输模型之外:
//   - 内部 UUID:attempt.id(仅以 ::text 取出用于构造不透明游标,绝不进入响应)、delivery_id、
//     lease_owner。
//   - 签名 / 传输机密:secret_version(轮换状态)、protocol_signature_version 与
//     request_timestamp(签名信封构造 plumbing,非投递结局)。
//   - 租约 plumbing:lease_owner / lease_generation / lease_expires_at(内部 worker 租约机制;
//     LEASE_EXPIRED **结局**是取证事实,精确租约截止时刻是 plumbing)。
//   - response_body_truncated **排除**:它是商户端点实际 HTTP 响应正文的截断切片——任意未经
//     curated 的远端内容,可能含错误堆栈、回显令牌或 PII,故刻意不投影。改投影
//     response_body_digest,以 response_body_sha256 十六进制暴露:一个单向 sha256(000030 CHECK
//     octet_length = 32),使运营可判断两次尝试是否拿到相同响应正文而**不**暴露任何正文内容。
//   - resolved_ip / remote_ip **投影**(以 text)。与 000062 投递级 reader(视其为 attempt 级
//     噪声而排除)不同,它们正是尝试级下钻的核心:该次尝试实际连到了哪个地址(SSRF / DNS
//     重绑定取证)。它们是商户自己的目标基础设施地址,非平台机密。
//
// 公共业务身份 delivery_no(whd_...)未落在 delivery_attempts(表上只有内部 delivery_id 链接),
// 故函数 INNER JOIN webhook.deliveries 暴露 delivery_no,使一次尝试可被运营关联到其父投递
// (attempt → delivery_no),运营再据此转向 000062 投递 reader 获取 event / invoice 关联。该链接
// NOT NULL + ON DELETE RESTRICT(000030:189-190),内连接绝不丢行或产生重复。
//
// 可空字段以指针 + omitempty 表达缺失,绝不误判为 503。
type WebhookDeliveryAttempt struct {
	DeliveryNo         string     `json:"delivery_no"`
	AttemptNo          int        `json:"attempt_no"`
	Outcome            string     `json:"outcome"`
	ResponseStatus     *int       `json:"response_status,omitempty"`
	ResolvedIP         *string    `json:"resolved_ip,omitempty"`
	RemoteIP           *string    `json:"remote_ip,omitempty"`
	ResponseBodySHA256 *string    `json:"response_body_sha256,omitempty"`
	ErrorCode          *string    `json:"error_code,omitempty"`
	DurationMS         *int64     `json:"duration_ms,omitempty"`
	StartedAt          time.Time  `json:"started_at"`
	CompletedAt        *time.Time `json:"completed_at,omitempty"`
	NextRetryAt        *time.Time `json:"next_retry_at,omitempty"`
}

// webhookDeliveryAttemptCursor 是 webhook 投递尝试台账列表的稳定 keyset 游标位置,由内部
// id(uuid v7,主键、时间有序)构成。尝试天然按落库时间访问,故用主键 id 作单列 keyset 并
// **降序**(最新优先);id 仅活在不透明游标内部,绝不作为响应字段暴露。present 为 false 表示
// "从最新一条开始"。
type webhookDeliveryAttemptCursor struct {
	present bool
	id      string
}

// webhookDeliveryAttemptRow 把一条只读 webhook 投递尝试投影与其不透明游标令牌配对,仅在包内
// 流转,借此使 WebhookDeliveryAttempt 保持纯白名单(不含任何内部 id 字段)。
type webhookDeliveryAttemptRow struct {
	entry  WebhookDeliveryAttempt
	cursor string
}

// WebhookDeliveryAttemptRepository 是只读全局 webhook 投递尝试台账的仓储边界。方法为只读:
// 它不直读原始表,而是经 app 池调用 SECURITY DEFINER 函数(migrations/000063)。尝试是全局
// 取证数据(无面向租户的公共寻址维度),scope 仅用于承载可信标记与执行上下限校验,SQL 内不
// 施加 merchant 过滤(授权由服务层的 setting.read + PlatformAllowed 断言完成)。
type WebhookDeliveryAttemptRepository interface {
	ListWebhookDeliveryAttempts(
		ctx context.Context,
		scope AuthorizationScope,
		cursor webhookDeliveryAttemptCursor,
		fetchLimit int,
	) ([]webhookDeliveryAttemptRow, error)
}

// AdminWebhookDeliveryAttemptReader 是 webhook 投递尝试台账只读 HTTP 处理器所依赖的窄边界。
type AdminWebhookDeliveryAttemptReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[WebhookDeliveryAttempt], error)
}

// AdminWebhookDeliveryAttemptService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 WebhookDeliveryAttemptRepository。调用方
// 自行拥有 context 截止时间;本服务从不新建或延长它。
type AdminWebhookDeliveryAttemptService struct {
	repository WebhookDeliveryAttemptRepository
}

func NewAdminWebhookDeliveryAttemptService(
	repository WebhookDeliveryAttemptRepository,
) (*AdminWebhookDeliveryAttemptService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminWebhookDeliveryAttemptService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)分页列出
// 全局 webhook 投递尝试台账。游标为不透明令牌(见 encodeWebhookDeliveryAttemptCursor)。
func (service *AdminWebhookDeliveryAttemptService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[WebhookDeliveryAttempt], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[WebhookDeliveryAttempt]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[WebhookDeliveryAttempt]{}, err
	}
	limit, err := normalizeListOptions(options, validWebhookDeliveryAttemptCursor)
	if err != nil {
		return Page[WebhookDeliveryAttempt]{}, err
	}
	cursor, err := decodeWebhookDeliveryAttemptCursorOptional(options.After)
	if err != nil {
		return Page[WebhookDeliveryAttempt]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[WebhookDeliveryAttempt]{}, err
	}
	// 全局平台取证数据只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的授予
	// fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而泄露全站 webhook
	// 投递尝试台账。
	if !scope.PlatformAllowed {
		return Page[WebhookDeliveryAttempt]{}, ErrForbidden
	}
	rows, err := service.repository.ListWebhookDeliveryAttempts(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[WebhookDeliveryAttempt]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validWebhookDeliveryAttempt(row.entry) {
			return Page[WebhookDeliveryAttempt]{}, ErrUnavailable
		}
	}
	return webhookDeliveryAttemptPage(rows, limit), nil
}

func webhookDeliveryAttemptPage(
	rows []webhookDeliveryAttemptRow,
	limit int,
) Page[WebhookDeliveryAttempt] {
	page := Page[WebhookDeliveryAttempt]{
		Items: make([]WebhookDeliveryAttempt, 0, min(len(rows), limit)),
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

// encodeWebhookDeliveryAttemptCursor 把最后一条返回行的 keyset 位置(内部 id)编码为 base64url
// 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码即可还原其中的
// 内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源身份。本端点刻意不
// 提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeWebhookDeliveryAttemptCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeWebhookDeliveryAttemptCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeWebhookDeliveryAttemptCursorOptional(
	token string,
) (webhookDeliveryAttemptCursor, error) {
	if token == "" {
		return webhookDeliveryAttemptCursor{}, nil
	}
	return decodeWebhookDeliveryAttemptCursor(token)
}

// decodeWebhookDeliveryAttemptCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态非法
// 一律 ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeWebhookDeliveryAttemptCursor(
	token string,
) (webhookDeliveryAttemptCursor, error) {
	if token == "" || len(token) > 128 {
		return webhookDeliveryAttemptCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return webhookDeliveryAttemptCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return webhookDeliveryAttemptCursor{}, ErrInvalidRequest
	}
	return webhookDeliveryAttemptCursor{present: true, id: id}, nil
}

// validWebhookDeliveryAttemptCursor 是 normalizeListOptions 使用的游标格式校验器。
func validWebhookDeliveryAttemptCursor(value string) bool {
	_, err := decodeWebhookDeliveryAttemptCursor(value)
	return err == nil
}

// webhookDeliveryAttemptOutcomes 是 ck_webhook_attempt_outcome(000030:222-227)背书的合法结局
// 枚举。
var webhookDeliveryAttemptOutcomes = []string{
	"IN_PROGRESS", "SUCCEEDED", "RETRYABLE_FAILURE",
	"TERMINAL_FAILURE", "LEASE_EXPIRED",
}

// validLowerHexOfLength 校验 value 恰为 length 个小写十六进制字符([0-9a-f]),用于断言由
// encode(bytea,'hex') 产出的 sha256 摘要形态。写法对齐本包 validateCaseNo 的 hex 字节循环,
// 不引入跨包依赖或正则。
func validLowerHexOfLength(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, character := range []byte(value) {
		switch {
		case character >= '0' && character <= '9':
		case character >= 'a' && character <= 'f':
		default:
			return false
		}
	}
	return true
}

// validWebhookDeliveryAttempt 仅断言由数据库 CHECK 约束背书或形态可确定的不变量,避免对合法
// 但少见的数据误判为 503。与 000062 投递 reader 不同,本 reader 投影了 ck_webhook_attempt_
// completion(000030:235-246)所引用的全部列(outcome / completed_at / response_status /
// error_code / next_retry_at / duration_ms),故可**完整**断言该 completion 状态机,而非仅其
// 子集。所有断言均有 migrations/000030 的 CHECK 背书,且只使用被投影的列。
func validWebhookDeliveryAttempt(item WebhookDeliveryAttempt) bool {
	// 父投递公共号(deliveries.delivery_id varchar(40),whd_ 前缀 000030:131/154-156)。
	if !validBoundedText(item.DeliveryNo, 1, 40) {
		return false
	}
	// 结局枚举(ck_webhook_attempt_outcome 背书)。
	if !validStatus(item.Outcome, webhookDeliveryAttemptOutcomes...) {
		return false
	}
	// attempt_no >= 1(ck_webhook_attempt_counter 背书)。
	if item.AttemptNo < 1 {
		return false
	}
	// 可空 response_status:存在时须 ∈ [100,599](ck_webhook_attempt_response 背书)。
	if item.ResponseStatus != nil &&
		(*item.ResponseStatus < 100 || *item.ResponseStatus > 599) {
		return false
	}
	// 可空 duration_ms:存在时须 >= 0(ck_webhook_attempt_window 背书)。
	if item.DurationMS != nil && *item.DurationMS < 0 {
		return false
	}
	// 可空 response_body_sha256:存在时须为 64 位小写十六进制(源列 octet_length = 32,
	// ck_webhook_attempt_response 背书 → encode(...,'hex') = 64 hex)。
	if item.ResponseBodySHA256 != nil &&
		!validLowerHexOfLength(*item.ResponseBodySHA256, 64) {
		return false
	}
	// 可空 error_code:存在时须 1..64 有界文本(varchar(64))。
	if item.ErrorCode != nil && !validBoundedText(*item.ErrorCode, 1, 64) {
		return false
	}
	// 可空 resolved_ip / remote_ip:存在时须为非空有界文本(inet::text,IPv6 最长 45 字符)。
	if item.ResolvedIP != nil && !validBoundedText(*item.ResolvedIP, 1, 45) {
		return false
	}
	if item.RemoteIP != nil && !validBoundedText(*item.RemoteIP, 1, 45) {
		return false
	}
	// 强制时间戳(started_at NOT NULL)非零。
	if item.StartedAt.IsZero() {
		return false
	}
	// 可空时间戳存在时不得为零值;completed_at 存在时不得早于 started_at
	// (ck_webhook_attempt_window: completed_at IS NULL OR completed_at >= started_at)。
	if item.CompletedAt != nil {
		if item.CompletedAt.IsZero() || item.CompletedAt.Before(item.StartedAt) {
			return false
		}
	}
	if item.NextRetryAt != nil && item.NextRetryAt.IsZero() {
		return false
	}
	// completion 状态机(ck_webhook_attempt_completion,引用列全部投影 → 完整断言)。
	return validWebhookDeliveryAttemptCompletion(item)
}

// validWebhookDeliveryAttemptCompletion 完整断言 ck_webhook_attempt_completion(000030:235-246)
// 的结局↔终态字段一致性(全部引用列均被投影)。
func validWebhookDeliveryAttemptCompletion(item WebhookDeliveryAttempt) bool {
	switch item.Outcome {
	case "IN_PROGRESS":
		return item.CompletedAt == nil &&
			item.DurationMS == nil &&
			item.NextRetryAt == nil
	case "SUCCEEDED":
		return item.CompletedAt != nil &&
			item.ResponseStatus != nil &&
			*item.ResponseStatus >= 200 && *item.ResponseStatus <= 299 &&
			item.ErrorCode == nil &&
			item.NextRetryAt == nil
	case "RETRYABLE_FAILURE":
		return item.CompletedAt != nil &&
			item.ErrorCode != nil &&
			item.NextRetryAt != nil
	case "TERMINAL_FAILURE", "LEASE_EXPIRED":
		return item.CompletedAt != nil &&
			item.ErrorCode != nil &&
			item.NextRetryAt == nil
	default:
		return false
	}
}

var _ AdminWebhookDeliveryAttemptReader = (*AdminWebhookDeliveryAttemptService)(nil)
