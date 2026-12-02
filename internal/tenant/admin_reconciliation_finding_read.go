package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// ReconciliationFinding 仅包含面向管理员的公共、非密**支付对账取证**字段。对账发现台账
// (payments.payment_reconciliation_findings,migrations/000029)是 V29 post-paid 对账
// 的取证账本:对每一笔已进入终态、事后又暴露出「迟到最终性矛盾 / 规范链重组冲突 / 额外
// 精确转账」的发票,它记录发现类型 / 原因码、发现时刻的**先前 paid-outbox 状态**
// (含 paid_outbox_may_have_escaped —— 重复下发风险信号)、先前资金金额、一份 evidence
// jsonb 证据载荷、以及 Merkle 式指纹。它用于对账争议 / 重复下发风险取证。它无面向租户的
// 公共寻址维度、属平台级取证数据,读授权归属 setting.read(与币种 / 链上资产 / 汇率对 /
// rate provider / 报价台账 / 原始观测 / 定价快照同属"平台引用/配置/取证"一类),并在服务层
// 断言平台范围。
//
// **机密边界**:migrations/000029 仅对 w2cpay_state_owner 授了该表的 SELECT/INSERT
// (000029:471-474,对账写者),w2cpay_backup 经 table_owner 默认权限得 SELECT;**没有任何
// admin 运行时角色**(既非 w2cpay_api、也非 w2cpay_readonly)能直读该表。故本端点**不走
// 直接 SELECT**,而是经 app 池调用一个 SECURITY DEFINER 只读函数
// payments.admin_list_payment_reconciliation_findings_v1(migrations/000061),由该函数以
// curated 投影暴露合法取证列,函数内部**排除**原始证据 jsonb、两个 sha256 指纹与全部内部
// UUID。这与 000058 观测 reader、000060 报价候选 reader 定的 app-pool-calls-definer 边界
// 一致:app 池只能 EXECUTE 函数,永远不能直读原始表。
//
// 内部数据库标识与未授权载荷一律排除在本传输模型之外:
//   - 内部 UUID:id(仅以 ::text 取出用于构造不透明游标,绝不进入响应)、invoice_id /
//     allocation_id / settlement_transaction_id、四个 trigger_* 触发链接、
//     manual_review_case_id、prior_paid_outbox_id、prior_paid_outbox_locked_by。
//   - 原始载荷 / 指纹:evidence(逐发现原始证据 jsonb)、finding_fingerprint_sha256、
//     evidence_sha256 —— 函数从不投影。
//   - 公共业务身份:发票号 invoice_no 与人工审查案号 case_no 未反规范化落在该表(表上只有
//     内部 UUID 链接),故函数 INNER JOIN payments.invoices 与 payments.manual_review_cases
//     以暴露 invoice_no / case_no,使一条发现真正可被运营定位(finding → invoice → case)。
//     两个链接列均 NOT NULL + ON DELETE RESTRICT(000029:279-280、295-296),内连接绝不丢
//     行或产生重复。
//
// 金额一律以数据库 numeric(38,18) / numeric(78,0) 的十进制文本原样返回(函数内 ::text),
// 避免浮点精度损失。可空字段(prior_paid_outbox_last_error_code /
// prior_paid_outbox_published_at / paid_outbox_superseded_at)以指针 + omitempty 表达缺失,
// 绝不误判为 503。
type ReconciliationFinding struct {
	FindingNo                        string     `json:"finding_no"`
	InvoiceNo                        string     `json:"invoice_no"`
	CaseNo                           string     `json:"case_no"`
	FindingType                      string     `json:"finding_type"`
	ReasonCode                       string     `json:"reason_code"`
	PaidOutboxMayHaveEscaped         bool       `json:"paid_outbox_may_have_escaped"`
	PriorPaidOutboxState             string     `json:"prior_paid_outbox_state"`
	PriorPaidOutboxAggregateVersion  int64      `json:"prior_paid_outbox_aggregate_version"`
	PriorPaidOutboxAttemptCount      int        `json:"prior_paid_outbox_attempt_count"`
	PriorPaidOutboxAvailableAt       time.Time  `json:"prior_paid_outbox_available_at"`
	PriorPaidOutboxLastErrorCode     *string    `json:"prior_paid_outbox_last_error_code,omitempty"`
	PriorPaidOutboxPublishedAt       *time.Time `json:"prior_paid_outbox_published_at,omitempty"`
	PaidOutboxSupersededAt           *time.Time `json:"paid_outbox_superseded_at,omitempty"`
	PriorStatus                      string     `json:"prior_status"`
	PriorInvoiceVersion              int64      `json:"prior_invoice_version"`
	ReviewInvoiceVersion             int64      `json:"review_invoice_version"`
	TerminalStatusAt                 time.Time  `json:"terminal_status_at"`
	PriorFundingOutcome              string     `json:"prior_funding_outcome"`
	PriorReceivedPaymentAmount       string     `json:"prior_received_payment_amount"`
	PriorConfirmedPaymentAmount      string     `json:"prior_confirmed_payment_amount"`
	PriorReceivedAmountAtomic        string     `json:"prior_received_amount_atomic"`
	PriorConfirmedAmountAtomic       string     `json:"prior_confirmed_amount_atomic"`
	PriorDetectedAt                  time.Time  `json:"prior_detected_at"`
	PriorPaidAt                      time.Time  `json:"prior_paid_at"`
	FoundAt                          time.Time  `json:"found_at"`
	CreatedAt                        time.Time  `json:"created_at"`
}

// reconciliationFindingCursor 是对账发现台账列表的稳定 keyset 游标位置,由内部 id(uuid,
// 主键)构成。发现天然按落库时间访问,故用主键 id 作单列 keyset 并**降序**(最新优先);
// id 仅活在不透明游标内部,绝不作为响应字段暴露。present 为 false 表示"从最新一条开始"。
type reconciliationFindingCursor struct {
	present bool
	id      string
}

// reconciliationFindingRow 把一条只读对账发现投影与其不透明游标令牌配对,仅在包内流转。
// 借此使 ReconciliationFinding 保持纯白名单(不含任何内部 id 字段)。
type reconciliationFindingRow struct {
	entry  ReconciliationFinding
	cursor string
}

// ReconciliationFindingRepository 是只读全局对账发现台账的仓储边界。方法为只读:它不直读
// 原始表,而是经 app 池调用 SECURITY DEFINER 函数(migrations/000061)。发现是全局取证
// 数据(无面向租户的公共寻址维度),scope 仅用于承载可信标记与执行上下限校验,SQL 内不施加
// merchant 过滤(授权由服务层的 setting.read + PlatformAllowed 断言完成)。
type ReconciliationFindingRepository interface {
	ListReconciliationFindings(
		ctx context.Context,
		scope AuthorizationScope,
		cursor reconciliationFindingCursor,
		fetchLimit int,
	) ([]reconciliationFindingRow, error)
}

// AdminReconciliationFindingReader 是对账发现台账只读 HTTP 处理器所依赖的窄边界。
type AdminReconciliationFindingReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[ReconciliationFinding], error)
}

// AdminReconciliationFindingService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 ReconciliationFindingRepository。调用方
// 自行拥有 context 截止时间;本服务从不新建或延长它。
type AdminReconciliationFindingService struct {
	repository ReconciliationFindingRepository
}

func NewAdminReconciliationFindingService(
	repository ReconciliationFindingRepository,
) (*AdminReconciliationFindingService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminReconciliationFindingService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)分页列出
// 全局对账发现台账。游标为不透明令牌(见 encodeReconciliationFindingCursor)。
func (service *AdminReconciliationFindingService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[ReconciliationFinding], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[ReconciliationFinding]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[ReconciliationFinding]{}, err
	}
	limit, err := normalizeListOptions(options, validReconciliationFindingCursor)
	if err != nil {
		return Page[ReconciliationFinding]{}, err
	}
	cursor, err := decodeReconciliationFindingCursorOptional(options.After)
	if err != nil {
		return Page[ReconciliationFinding]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[ReconciliationFinding]{}, err
	}
	// 全局平台取证数据只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的授予
	// fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而泄露全站对账
	// 发现台账。
	if !scope.PlatformAllowed {
		return Page[ReconciliationFinding]{}, ErrForbidden
	}
	rows, err := service.repository.ListReconciliationFindings(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[ReconciliationFinding]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validReconciliationFinding(row.entry) {
			return Page[ReconciliationFinding]{}, ErrUnavailable
		}
	}
	return reconciliationFindingPage(rows, limit), nil
}

func reconciliationFindingPage(
	rows []reconciliationFindingRow,
	limit int,
) Page[ReconciliationFinding] {
	page := Page[ReconciliationFinding]{
		Items: make([]ReconciliationFinding, 0, min(len(rows), limit)),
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

// encodeReconciliationFindingCursor 把最后一条返回行的 keyset 位置(内部 id)编码为
// base64url 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码
// 即可还原其中的内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源
// 身份。本端点刻意不提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeReconciliationFindingCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeReconciliationFindingCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeReconciliationFindingCursorOptional(
	token string,
) (reconciliationFindingCursor, error) {
	if token == "" {
		return reconciliationFindingCursor{}, nil
	}
	return decodeReconciliationFindingCursor(token)
}

// decodeReconciliationFindingCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态
// 非法一律 ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeReconciliationFindingCursor(
	token string,
) (reconciliationFindingCursor, error) {
	if token == "" || len(token) > 128 {
		return reconciliationFindingCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return reconciliationFindingCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return reconciliationFindingCursor{}, ErrInvalidRequest
	}
	return reconciliationFindingCursor{present: true, id: id}, nil
}

// validReconciliationFindingCursor 是 normalizeListOptions 使用的游标格式校验器。
func validReconciliationFindingCursor(value string) bool {
	_, err := decodeReconciliationFindingCursor(value)
	return err == nil
}

// validReconciliationFinding 仅断言由数据库 CHECK 约束背书或形态可确定的不变量,避免对
// 合法但少见的数据误判为 503。所有断言均有 migrations/000029:331-422 的 CHECK 背书,且
// **只使用被投影的列**:凡引用未投影列的 CHECK(may_have_escaped 派生、PROCESSING ⇒
// locked_by/locked_until,均依赖 prior_paid_outbox_locked_by/_locked_until)一律不断言。
// 金额仅做 numeric::text 的格式校验(validAmountText)与「received == confirmed」的字符串
// 等值断言(等值同标度 numeric 渲染逐字节相同,CHECK 背书其相等),不做数值 > 0 或大小序
// 断言(照 000058/000060 取舍,避免对合法数据误判为 503,数值区间由 DB CHECK 背书)。
func validReconciliationFinding(item ReconciliationFinding) bool {
	if !validBoundedText(item.FindingNo, 1, 40) ||
		!validBoundedText(item.InvoiceNo, 1, 40) ||
		!validBoundedText(item.CaseNo, 1, 40) {
		return false
	}
	// finding_type ⇄ reason_code 配对(ck_payment_reconciliation_finding_type 背书):
	// 三种发现类型各绑定唯一原因码;default 兜住枚举本身。触发链接列(trigger_*)未投影,
	// 不断言。
	switch item.FindingType {
	case "LATE_FINALITY_CONTRADICTION":
		if item.ReasonCode != "V29_LATE_FINALITY_CONTRADICTION" {
			return false
		}
	case "CANONICAL_REORG_CONFLICT":
		if item.ReasonCode != "V29_CANONICAL_REORG_CONFLICT" {
			return false
		}
	case "ADDITIONAL_EXACT_TRANSFER":
		if item.ReasonCode != "V29_ADDITIONAL_EXACT_TRANSFER" {
			return false
		}
	default:
		return false
	}
	// 版本(ck_payment_reconciliation_versions 背书):prior >= 1、review = prior + 1、
	// prior_status ∈ {PAID, MANUAL_REVIEW}。
	if item.PriorInvoiceVersion < 1 ||
		item.ReviewInvoiceVersion != item.PriorInvoiceVersion+1 ||
		!validStatus(item.PriorStatus, "PAID", "MANUAL_REVIEW") {
		return false
	}
	// paid-outbox 状态(ck_payment_reconciliation_paid_outbox 背书,仅断言投影列部分):
	// state 枚举、aggregate_version >= 1、attempt_count >= 0。
	if !validStatus(
		item.PriorPaidOutboxState,
		"PENDING", "FAILED", "PROCESSING", "PUBLISHED", "DEAD",
	) ||
		item.PriorPaidOutboxAggregateVersion < 1 ||
		item.PriorPaidOutboxAttemptCount < 0 {
		return false
	}
	// PUBLISHED ⇒ published_at 非空且 superseded_at 空;非 PUBLISHED ⇒ published_at 空且
	// superseded_at 非空(ck_payment_reconciliation_paid_outbox 背书,两列均已投影)。
	if item.PriorPaidOutboxState == "PUBLISHED" {
		if item.PriorPaidOutboxPublishedAt == nil ||
			item.PaidOutboxSupersededAt != nil {
			return false
		}
	} else {
		if item.PriorPaidOutboxPublishedAt != nil ||
			item.PaidOutboxSupersededAt == nil {
			return false
		}
	}
	// 金额(ck_payment_reconciliation_money 背书):funding_outcome = EXACT、四金额均为
	// 合法 numeric::text、received == confirmed(常规与原子标度各自字符串等值)。
	if item.PriorFundingOutcome != "EXACT" ||
		!validAmountText(item.PriorReceivedPaymentAmount) ||
		!validAmountText(item.PriorConfirmedPaymentAmount) ||
		!validAmountText(item.PriorReceivedAmountAtomic) ||
		!validAmountText(item.PriorConfirmedAmountAtomic) ||
		item.PriorReceivedPaymentAmount != item.PriorConfirmedPaymentAmount ||
		item.PriorReceivedAmountAtomic != item.PriorConfirmedAmountAtomic {
		return false
	}
	// 可空 last_error_code:存在时须 1..64 有界文本。
	if item.PriorPaidOutboxLastErrorCode != nil &&
		!validBoundedText(*item.PriorPaidOutboxLastErrorCode, 1, 64) {
		return false
	}
	// 强制时间戳(NOT NULL 列)非零。
	if item.PriorPaidOutboxAvailableAt.IsZero() ||
		item.TerminalStatusAt.IsZero() ||
		item.PriorDetectedAt.IsZero() ||
		item.PriorPaidAt.IsZero() ||
		item.FoundAt.IsZero() ||
		item.CreatedAt.IsZero() {
		return false
	}
	// 时间序:terminal_status_at <= found_at、created_at >= found_at
	// (ck_payment_reconciliation_time 背书);prior_detected_at <= prior_paid_at
	// (ck_payment_reconciliation_money 背书)。
	if item.TerminalStatusAt.After(item.FoundAt) ||
		item.CreatedAt.Before(item.FoundAt) ||
		item.PriorDetectedAt.After(item.PriorPaidAt) {
		return false
	}
	// 可空时间戳:存在(非 nil)时不得为零值。
	if item.PriorPaidOutboxPublishedAt != nil &&
		item.PriorPaidOutboxPublishedAt.IsZero() {
		return false
	}
	if item.PaidOutboxSupersededAt != nil &&
		item.PaidOutboxSupersededAt.IsZero() {
		return false
	}
	return true
}

var _ AdminReconciliationFindingReader = (*AdminReconciliationFindingService)(nil)
