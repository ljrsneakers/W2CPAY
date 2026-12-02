package tenant

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ManualReviewCaseListFilter 是只读人工审查案列表端点可选的服务端过滤条件。零值表示
// 不过滤，端点行为与引入过滤前完全一致。人工审查案是运营 triage 的入口——无服务端
// 过滤时几乎无法定位一批待处理案（按状态 / 原因码 / 时间窗 / 是否仍等链上确认筛选），
// 故这些过滤维度是本端点的核心可用性能力，而非锦上添花。
//
// 所有过滤都作为附加的 WHERE 谓词施加在授权范围（$1 平台放行 / $2 受限 merchant
// 集合）与 keyset 游标之上，绝不改变 ORDER BY 或游标语义——因此与既有分页完全兼容：
// 过滤谓词跨页稳定，末项键（case_no）仍是稳定的排他游标。过滤条件从不参与授权范围
// 计算（scope-not-from-query）：它只能收窄结果，永远不能拓宽调用方本已授权可见的行集。
//
// 本类型刻意独立于订单类 OrderListFilter 与审计类 AuditListFilter：人工审查案的过滤
// 维度（status / reason_code / pending_chain_work）与订单的生命周期 / 财务维度、审计的
// 动作 / 资源类型维度语义不同，共用一个结构会把互不相关的字段强行耦合。三者只共享
// 真正泛用的解析原语（allowedOrderQueryParams / parseOptionalRFC3339 /
// parseOptionalCanonicalBool），不共享领域字段。
type ManualReviewCaseListFilter struct {
	// Status 若非空，则精确匹配审查案状态（mrc.status）。取值必须是
	// manualReviewCaseStatusValues 之一（OPEN / IN_PROGRESS / RESOLVED / CANCELLED），
	// 否则请求在 HTTP 层即被拒为 400。这是运营 triage 的规范键——“列出全部仍 OPEN /
	// IN_PROGRESS 的待处理案”。
	Status string
	// ReasonCode 若非空，则精确匹配审查案原因码（mrc.reason_code）。取值须为规范文本
	// （1..64，与列约束及 validManualReviewCase 对 ReasonCode 的形态校验一致），否则
	// 请求在 HTTP 层即被拒为 400。原因码随风控策略演进增长，故只做形态与边界校验、
	// 刻意不做枚举白名单。
	ReasonCode string
	// CreatedFrom / CreatedTo 若非 nil，构成对 created_at 的半开区间过滤
	// [CreatedFrom, CreatedTo)。两者都设置时必须 CreatedFrom < CreatedTo。时间戳一律
	// 归一到 UTC。这是按时间窗定位一批审查案的规范键。
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	// PendingChainWork 是三态布尔过滤（nil = 不过滤 / true = 仅仍等链上确认 /
	// false = 仅不再等链上确认），匹配 mrc.pending_chain_work 列。这是运营“找出仍等
	// 链上确认的审查案”的规范键，与状态 / 原因码正交。HTTP 层只接受规范字面量
	// "true" / "false"，其它（含空串、大小写变体）一律 400。
	PendingChainWork *bool
}

// IsZero 报告过滤器是否为空（不施加任何过滤）。仓储层据此可完全复用既有的无过滤
// 语义，零值过滤器在 SQL 中等价于全部恒真谓词。
func (filter ManualReviewCaseListFilter) IsZero() bool {
	return filter.Status == "" &&
		filter.ReasonCode == "" &&
		filter.CreatedFrom == nil &&
		filter.CreatedTo == nil &&
		filter.PendingChainWork == nil
}

// validManualReviewCaseListFilter 是防御性后置断言:状态(若有)须在枚举内,原因码
// (若有)须在形态边界内,时间区间(若两端都有)须严格前进;三态布尔恒合法。服务层
// 在进入授权与仓储前做最终校验,与 HTTP 层解析校验互为纵深。
func validManualReviewCaseListFilter(filter ManualReviewCaseListFilter) bool {
	if filter.Status != "" &&
		!validStatus(filter.Status, manualReviewCaseStatusValues...) {
		return false
	}
	if filter.ReasonCode != "" && !validBoundedText(filter.ReasonCode, 1, 64) {
		return false
	}
	if filter.CreatedFrom != nil &&
		filter.CreatedTo != nil &&
		!filter.CreatedFrom.Before(*filter.CreatedTo) {
		return false
	}
	return true
}

// manualReviewStatusArg / manualReviewReasonCodeArg 把可空的精确文本过滤映射为 SQL
// 文本参数:空串表示"不过滤"。SQL 侧以 `($n::text = '' OR <col> = $n::text)` 施加,
// 空串命中恒真分支。
func manualReviewStatusArg(filter ManualReviewCaseListFilter) string {
	return filter.Status
}

func manualReviewReasonCodeArg(filter ManualReviewCaseListFilter) string {
	return filter.ReasonCode
}

// manualReviewCreatedFromArg / manualReviewCreatedToArg 把可空的时间边界映射为
// *time.Time SQL 参数:nil 表示该边界不过滤。SQL 侧以
// `($n::timestamptz IS NULL OR mrc.created_at >= $n::timestamptz)` 及 `< $m` 施加
// 半开区间 [from, to)。
func manualReviewCreatedFromArg(filter ManualReviewCaseListFilter) *time.Time {
	return filter.CreatedFrom
}

func manualReviewCreatedToArg(filter ManualReviewCaseListFilter) *time.Time {
	return filter.CreatedTo
}

// manualReviewPendingChainWorkArg 把三态链上工作标志映射为可空 *bool SQL 参数:nil
// 表示"不过滤"。SQL 侧以 `($n::boolean IS NULL OR mrc.pending_chain_work = $n::boolean)`
// 施加,nil 命中恒真分支。
func manualReviewPendingChainWorkArg(filter ManualReviewCaseListFilter) *bool {
	return filter.PendingChainWork
}

// validateManualReviewListRequest 是人工审查案列表端点的请求校验:在共享只读传输
// 校验(GET + 空体 + no-store 头)之上,接受 limit / cursor 两个分页参数,外加 status /
// reason_code / created_from / created_to / pending_chain_work 等可选过滤参数;出现
// 任何其它查询参数、或任一参数重复出现,一律 400。
//
// 它刻意不修改、不放宽被其它只读端点共享的严格 validateAdminReadListRequest(后者仅
// 允许 limit / cursor)——过滤能力只在明确支持它的端点开启,避免其它端点静默接受并
// 忽略无效过滤参数。分页参数(limit / cursor)的解析口径与 validateOrderListRequest /
// validateAuditListRequest 逐字一致。
func validateManualReviewListRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (ListOptions, ManualReviewCaseListFilter, bool) {
	if !validateAdminReadTransport(writer, request) {
		return ListOptions{}, ManualReviewCaseListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, ManualReviewCaseListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "limit", "cursor", "status", "reason_code", "created_from", "created_to", "pending_chain_work") {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, ManualReviewCaseListFilter{}, false
	}

	var options ListOptions
	if entries, exists := values["limit"]; exists {
		value := entries[0]
		if !isCanonicalPositiveDecimal(value) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, ManualReviewCaseListFilter{}, false
		}
		limit, parseErr := strconv.Atoi(value)
		if parseErr != nil || limit < 1 || limit > 100 {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, ManualReviewCaseListFilter{}, false
		}
		options.Limit = limit
	}
	if entries, exists := values["cursor"]; exists {
		if entries[0] == "" ||
			len(entries[0]) > 128 ||
			entries[0] != strings.TrimSpace(entries[0]) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, ManualReviewCaseListFilter{}, false
		}
		options.After = entries[0]
	}

	filter, ok := parseManualReviewFilterValues(writer, values)
	if !ok {
		return ListOptions{}, ManualReviewCaseListFilter{}, false
	}
	return options, filter, true
}

// validateManualReviewExportRequest 是人工审查案导出端点的请求校验:在导出专用的传输
// 校验(GET + 空体,流式响应头)之上,接受 status / reason_code / created_from /
// created_to / pending_chain_work 等可选过滤参数(导出无 limit / cursor 分页参数);出现
// 任何其它查询参数、或任一参数重复出现,一律 400。
//
// 导出此前只接受无参数 GET(完全拒绝查询字符串);改为白名单化既支持过滤,又拒绝未知
// 参数——杜绝把拼写错误的过滤条件静默当作"导出全量"执行(可能导出远超预期、直至硬上界
// 的数据集)。传输校验复用领域无关的 validateAdminPaymentIntentExportTransport(纯 GET +
// 空体 + no-store,绝不看查询串):它虽以支付意图命名,实为共享的 admin 导出传输校验器
// (发票 / 支付意图 / 审计导出亦复用它)——该校验器只含 HTTP 方法 / 请求体 / 响应头逻辑、
// 零支付意图领域细节,与承载领域字段的 OrderListFilter 不同,故复用它不违背"人工审查
// 过滤契约独立"原则。
func validateManualReviewExportRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (ManualReviewCaseListFilter, bool) {
	if !validateAdminPaymentIntentExportTransport(writer, request) {
		return ManualReviewCaseListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return ManualReviewCaseListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "status", "reason_code", "created_from", "created_to", "pending_chain_work") {
		writeAdminReadInvalidRequest(writer)
		return ManualReviewCaseListFilter{}, false
	}
	return parseManualReviewFilterValues(writer, values)
}

// parseManualReviewFilterValues 解析已拆分、已白名单化的查询值中的可选过滤字段
// (status / reason_code / created_from / created_to / pending_chain_work)。调用方须
// 已保证每个键至多一个值且键集合合法。status 必须是 manualReviewCaseStatusValues
// 之一;reason_code 须为规范文本(1..64);时间戳必须是严格的 RFC3339,两端都给出时
// 必须构成前进区间 [from, to);pending_chain_work 须为规范字面量 "true"/"false"。
// 任一非法即写 400 并返回 false。
func parseManualReviewFilterValues(
	writer http.ResponseWriter,
	values url.Values,
) (ManualReviewCaseListFilter, bool) {
	var filter ManualReviewCaseListFilter
	if entries, exists := values["status"]; exists {
		status := entries[0]
		if !validStatus(status, manualReviewCaseStatusValues...) {
			writeAdminReadInvalidRequest(writer)
			return ManualReviewCaseListFilter{}, false
		}
		filter.Status = status
	}
	if entries, exists := values["reason_code"]; exists {
		reasonCode := entries[0]
		if !validBoundedText(reasonCode, 1, 64) {
			writeAdminReadInvalidRequest(writer)
			return ManualReviewCaseListFilter{}, false
		}
		filter.ReasonCode = reasonCode
	}
	from, ok := parseOptionalRFC3339(writer, values, "created_from")
	if !ok {
		return ManualReviewCaseListFilter{}, false
	}
	to, ok := parseOptionalRFC3339(writer, values, "created_to")
	if !ok {
		return ManualReviewCaseListFilter{}, false
	}
	if from != nil && to != nil && !from.Before(*to) {
		writeAdminReadInvalidRequest(writer)
		return ManualReviewCaseListFilter{}, false
	}
	filter.CreatedFrom = from
	filter.CreatedTo = to
	pendingChainWork, ok := parseOptionalCanonicalBool(writer, values, "pending_chain_work")
	if !ok {
		return ManualReviewCaseListFilter{}, false
	}
	filter.PendingChainWork = pendingChainWork
	return filter, true
}
