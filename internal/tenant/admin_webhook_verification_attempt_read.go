package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// WebhookVerificationAttempt 仅包含面向管理员的公共、非密**webhook 端点验证尝试**取证字段。
// webhook.verification_attempts(migrations/000031:45-79,并由 000032:5-39 扩展)记录 webhook
// 端点所有权 / 挑战验证作业的时间线:平台对某端点下发加密挑战,worker 解析端点 URL、连接以
// 证明控制权,尝试落入 PENDING / VERIFIED / FAILED / CONSUMED 之一。这是 SSRF 与端点验证的
// 取证轨迹——该次验证尝试实际解析到 / 连接自哪个地址(resolved_ip / remote_ip)、证据(收据
// 证明)的 sha256、无法完成挑战时的失败码,以及下发 / 验证 / 消费 / 失败时刻。它回答"端点 X
// 是否曾验证通过、从哪个 IP、若失败因何失败"。它无面向租户的公共寻址维度、属平台级取证数据,
// 读授权归属 setting.read,并在服务层断言平台范围。
//
// **机密边界**:与全部 webhook 表一致,verification_attempts 处在整 schema `REVOKE ALL FROM
// PUBLIC` 之下,其 SELECT 除属主外仅授给 w2cpay_backup(000030:728,灾备);**没有任何 admin
// 运行时角色**(既非 w2cpay_api、也非 w2cpay_readonly)能直读它,且 w2cpay_readonly 连
// schema webhook 的 USAGE 都不持有。故本端点**不走直接 SELECT**,而是经 app 池调用 SECURITY
// DEFINER 只读函数 webhook.admin_list_webhook_verification_attempts_v1(migrations/000064),由
// 该函数以 curated 投影暴露合法取证列。这与 000058 / 000060 / 000061 / 000062 / 000063 定的
// app-pool-calls-definer 边界一致:app 池只能 EXECUTE 函数,永远不能直读原始表。
//
// 内部数据库标识与未授权载荷一律排除在本传输模型之外:
//   - 内部 UUID:attempt.id(仅以 ::text 取出用于构造不透明游标,绝不进入响应)、endpoint_id、
//     lease_owner。
//   - 挑战 / 机密族:challenge_ciphertext(加密的挑战令牌)、challenge_nonce(其 AES-GCM
//     nonce)、challenge_key_version(KEK 轮换状态)、challenge_digest(机密挑战本身的 sha256)、
//     url_digest(验证输入 plumbing:尝试时刻 URL 的 sha256——取证价值含糊,依"存疑即排除"
//     刻意不投影;改投影当前端点 URL)。
//   - 租约 plumbing:lease_owner / lease_generation / locked_until(内部 worker 租约 fencing)。
//   - evidence_digest **投影**,以 evidence_sha256 十六进制暴露:收据证明的单向 sha256(000031
//     CHECK octet_length = 32),精确镜像 000063 的 response_body_sha256。它使运营可判断两次
//     尝试是否产出相同证据而**不**暴露证据内容(原始证据从不落库,仅存摘要)。
//   - resolved_ip / remote_ip **投影**(以 text):验证取证轨迹的核心——该次尝试实际解析到 /
//     连接自哪个地址(SSRF / DNS 重绑定)。它们是商户自己的目标基础设施地址,非平台机密。
//   - failure_code **投影**(FAILED 原因,^[A-Z0-9_]{3,64}$;面向运营的错误码,非机密)。
//
// 公共业务身份(endpoint_no whep_...、SSRF 校验过的 host、归一化回调 URL)未落在
// verification_attempts(表上只有内部 endpoint_id 链接),故函数 INNER JOIN webhook.endpoints
// 暴露它们,使一次尝试可被运营关联到其端点,并把 resolved_ip / remote_ip 与端点声明的 host
// 比对(DNS 重绑定检测)。该链接 NOT NULL + ON DELETE RESTRICT(000031:47),内连接绝不丢行
// 或产生重复。
//
// 可空字段以指针 + omitempty 表达缺失,绝不误判为 503。
type WebhookVerificationAttempt struct {
	EndpointNo            string     `json:"endpoint_no"`
	EndpointHost          string     `json:"endpoint_host"`
	EndpointURL           string     `json:"endpoint_url"`
	EndpointConfigVersion int64      `json:"endpoint_config_version"`
	Status                string     `json:"status"`
	EvidenceSHA256        *string    `json:"evidence_sha256,omitempty"`
	ResolvedIP            *string    `json:"resolved_ip,omitempty"`
	RemoteIP              *string    `json:"remote_ip,omitempty"`
	FailureCode           *string    `json:"failure_code,omitempty"`
	ExpiresAt             time.Time  `json:"expires_at"`
	VerifiedAt            *time.Time `json:"verified_at,omitempty"`
	ConsumedAt            *time.Time `json:"consumed_at,omitempty"`
	FailedAt              *time.Time `json:"failed_at,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
}

// webhookVerificationAttemptCursor 是 webhook 验证尝试台账列表的稳定 keyset 游标位置,由内部
// id 构成。尝试按主键 id 单列 keyset 并**降序**(最新优先);id 仅活在不透明游标内部,绝不作为
// 响应字段暴露。present 为 false 表示"从最新一条开始"。
type webhookVerificationAttemptCursor struct {
	present bool
	id      string
}

// webhookVerificationAttemptRow 把一条只读 webhook 验证尝试投影与其不透明游标令牌配对,仅在包
// 内流转,借此使 WebhookVerificationAttempt 保持纯白名单(不含任何内部 id 字段)。
type webhookVerificationAttemptRow struct {
	entry  WebhookVerificationAttempt
	cursor string
}

// WebhookVerificationAttemptRepository 是只读全局 webhook 验证尝试台账的仓储边界。方法为只读:
// 它不直读原始表,而是经 app 池调用 SECURITY DEFINER 函数(migrations/000064)。尝试是全局取证
// 数据(无面向租户的公共寻址维度),scope 仅用于承载可信标记与执行上下限校验,SQL 内不施加
// merchant 过滤(授权由服务层的 setting.read + PlatformAllowed 断言完成)。
type WebhookVerificationAttemptRepository interface {
	ListWebhookVerificationAttempts(
		ctx context.Context,
		scope AuthorizationScope,
		cursor webhookVerificationAttemptCursor,
		fetchLimit int,
	) ([]webhookVerificationAttemptRow, error)
}

// AdminWebhookVerificationAttemptReader 是 webhook 验证尝试台账只读 HTTP 处理器所依赖的窄边界。
type AdminWebhookVerificationAttemptReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[WebhookVerificationAttempt], error)
}

// AdminWebhookVerificationAttemptService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 WebhookVerificationAttemptRepository。调用方
// 自行拥有 context 截止时间;本服务从不新建或延长它。
type AdminWebhookVerificationAttemptService struct {
	repository WebhookVerificationAttemptRepository
}

func NewAdminWebhookVerificationAttemptService(
	repository WebhookVerificationAttemptRepository,
) (*AdminWebhookVerificationAttemptService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminWebhookVerificationAttemptService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)分页列出
// 全局 webhook 验证尝试台账。游标为不透明令牌(见 encodeWebhookVerificationAttemptCursor)。
func (service *AdminWebhookVerificationAttemptService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[WebhookVerificationAttempt], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[WebhookVerificationAttempt]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[WebhookVerificationAttempt]{}, err
	}
	limit, err := normalizeListOptions(options, validWebhookVerificationAttemptCursor)
	if err != nil {
		return Page[WebhookVerificationAttempt]{}, err
	}
	cursor, err := decodeWebhookVerificationAttemptCursorOptional(options.After)
	if err != nil {
		return Page[WebhookVerificationAttempt]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[WebhookVerificationAttempt]{}, err
	}
	// 全局平台取证数据只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的授予
	// fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而泄露全站 webhook
	// 验证尝试台账。
	if !scope.PlatformAllowed {
		return Page[WebhookVerificationAttempt]{}, ErrForbidden
	}
	rows, err := service.repository.ListWebhookVerificationAttempts(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[WebhookVerificationAttempt]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validWebhookVerificationAttempt(row.entry) {
			return Page[WebhookVerificationAttempt]{}, ErrUnavailable
		}
	}
	return webhookVerificationAttemptPage(rows, limit), nil
}

func webhookVerificationAttemptPage(
	rows []webhookVerificationAttemptRow,
	limit int,
) Page[WebhookVerificationAttempt] {
	page := Page[WebhookVerificationAttempt]{
		Items: make([]WebhookVerificationAttempt, 0, min(len(rows), limit)),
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

// encodeWebhookVerificationAttemptCursor 把最后一条返回行的 keyset 位置(内部 id)编码为
// base64url 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码即可还原
// 其中的内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源身份。本端点刻意
// 不提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeWebhookVerificationAttemptCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeWebhookVerificationAttemptCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeWebhookVerificationAttemptCursorOptional(
	token string,
) (webhookVerificationAttemptCursor, error) {
	if token == "" {
		return webhookVerificationAttemptCursor{}, nil
	}
	return decodeWebhookVerificationAttemptCursor(token)
}

// decodeWebhookVerificationAttemptCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态
// 非法一律 ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeWebhookVerificationAttemptCursor(
	token string,
) (webhookVerificationAttemptCursor, error) {
	if token == "" || len(token) > 128 {
		return webhookVerificationAttemptCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return webhookVerificationAttemptCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return webhookVerificationAttemptCursor{}, ErrInvalidRequest
	}
	return webhookVerificationAttemptCursor{present: true, id: id}, nil
}

// validWebhookVerificationAttemptCursor 是 normalizeListOptions 使用的游标格式校验器。
func validWebhookVerificationAttemptCursor(value string) bool {
	_, err := decodeWebhookVerificationAttemptCursor(value)
	return err == nil
}

// webhookVerificationAttemptStatuses 是 ck_webhook_verification_status(000031:63-65)背书的合法
// 状态枚举。
var webhookVerificationAttemptStatuses = []string{
	"PENDING", "VERIFIED", "FAILED", "CONSUMED",
}

// validWebhookVerificationAttempt 仅断言由数据库 CHECK 约束背书或形态可确定的不变量,避免对合法
// 但少见的数据误判为 503。本 reader 投影了 ck_webhook_verification_lifecycle(000032:28-39)与
// ck_webhook_verification_failure(000032:23-25)所引用的**被投影**列(status / evidence /
// resolved_ip / remote_ip / verified_at / consumed_at / failure_code / failed_at),故可完整
// 断言这两条约束的可断言部分;lease_owner / locked_until 未被投影,故其相关子句不断言。所有
// 断言均有 migrations/000031 / 000032 的 CHECK 背书,且只使用被投影的列。
func validWebhookVerificationAttempt(item WebhookVerificationAttempt) bool {
	// 端点公共号(endpoints.endpoint_no varchar(40),whep_ 前缀 000030:13/28-30)。
	if !validBoundedText(item.EndpointNo, 1, 40) {
		return false
	}
	// 端点主机(endpoints.host,ck_webhook_endpoint_host char_length 1..253)。
	if !validBoundedText(item.EndpointHost, 1, 253) {
		return false
	}
	// 端点归一化 URL(endpoints.url_normalized,ck_webhook_endpoint_url char_length 12..2048)。
	if !validBoundedText(item.EndpointURL, 12, 2048) {
		return false
	}
	// endpoint_config_version >= 1(endpoints.ck_webhook_endpoint_version 背书;attempt 落库时
	// 复制自 endpoint.config_version)。
	if item.EndpointConfigVersion < 1 {
		return false
	}
	// 状态枚举(ck_webhook_verification_status 背书)。
	if !validStatus(item.Status, webhookVerificationAttemptStatuses...) {
		return false
	}
	// 可空 evidence_sha256:存在时须为 64 位小写十六进制(源列 octet_length = 32,
	// ck_webhook_verification_digests 背书 → encode(...,'hex') = 64 hex)。
	if item.EvidenceSHA256 != nil && !validLowerHexOfLength(*item.EvidenceSHA256, 64) {
		return false
	}
	// 可空 failure_code:存在时须 1..64 有界文本(varchar(64))。
	if item.FailureCode != nil && !validBoundedText(*item.FailureCode, 1, 64) {
		return false
	}
	// 可空 resolved_ip / remote_ip:存在时须为非空有界文本(inet::text,IPv6 最长 45 字符)。
	if item.ResolvedIP != nil && !validBoundedText(*item.ResolvedIP, 1, 45) {
		return false
	}
	if item.RemoteIP != nil && !validBoundedText(*item.RemoteIP, 1, 45) {
		return false
	}
	// 强制时间戳(created_at / expires_at NOT NULL)非零,且 expires_at > created_at
	// (ck_webhook_verification_expiry 000031:75 背书)。
	if item.CreatedAt.IsZero() || item.ExpiresAt.IsZero() {
		return false
	}
	if !item.ExpiresAt.After(item.CreatedAt) {
		return false
	}
	// 可空时间戳存在时不得为零值。
	if item.VerifiedAt != nil && item.VerifiedAt.IsZero() {
		return false
	}
	if item.ConsumedAt != nil && item.ConsumedAt.IsZero() {
		return false
	}
	if item.FailedAt != nil && item.FailedAt.IsZero() {
		return false
	}
	// 生命周期 + 失败状态机(引用列全部被投影 → 完整断言)。
	return validWebhookVerificationAttemptLifecycle(item)
}

// validWebhookVerificationAttemptLifecycle 断言 status 与被投影终态字段的一致性,融合
// ck_webhook_verification_lifecycle(000032:28-39,取其被投影列的部分:evidence_digest /
// resolved_ip / remote_ip / verified_at / consumed_at)与 ck_webhook_verification_failure
// (000032:23-25:FAILED ⇔ failure_code 与 failed_at 均非空,非 FAILED ⇔ 二者均空)。
// lease_owner / locked_until 未被投影,其相关子句不在此断言。
func validWebhookVerificationAttemptLifecycle(item WebhookVerificationAttempt) bool {
	hasEvidence := item.EvidenceSHA256 != nil
	hasResolved := item.ResolvedIP != nil
	hasRemote := item.RemoteIP != nil
	hasVerified := item.VerifiedAt != nil
	hasConsumed := item.ConsumedAt != nil
	hasFailureCode := item.FailureCode != nil
	hasFailedAt := item.FailedAt != nil
	switch item.Status {
	case "PENDING":
		return !hasEvidence && !hasResolved && !hasRemote &&
			!hasVerified && !hasConsumed &&
			!hasFailureCode && !hasFailedAt
	case "VERIFIED":
		return hasEvidence && hasResolved && hasRemote &&
			hasVerified && !hasConsumed &&
			!hasFailureCode && !hasFailedAt
	case "FAILED":
		return !hasEvidence && !hasResolved && !hasRemote &&
			!hasVerified && !hasConsumed &&
			hasFailureCode && hasFailedAt
	case "CONSUMED":
		return hasEvidence && hasResolved && hasRemote &&
			hasVerified && hasConsumed &&
			!hasFailureCode && !hasFailedAt
	default:
		return false
	}
}

var _ AdminWebhookVerificationAttemptReader = (*AdminWebhookVerificationAttemptService)(nil)
