package tenant

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// AuditListFilter 是只读审计日志列表端点可选的服务端过滤条件。零值表示不过滤，
// 端点行为与引入过滤前完全一致。审计日志无服务端过滤时几乎无法用于合规调查
// （无法按动作 / 资源类型 / 发起方 / 时间窗定位一笔操作），故这些过滤维度是审计
// 端点的核心可用性能力，而非锦上添花。
//
// 所有过滤都作为附加的 WHERE 谓词施加在授权范围（$1 平台放行 / $2 受限 merchant
// 集合）与 keyset 游标之上，绝不改变 ORDER BY 或游标语义——因此与既有分页完全兼容：
// 过滤谓词跨页稳定，末项键仍是稳定的排他游标。过滤条件从不参与授权范围计算
// （scope-not-from-query）：它只能收窄结果，永远不能拓宽调用方本已授权可见的行集。
//
// 本类型刻意独立于订单类 OrderListFilter：审计的过滤维度（action / resource_type /
// actor_type）与订单的生命周期 / 财务维度语义不同，共用一个结构会把互不相关的字段
// 强行耦合。两者只共享真正泛用的解析原语（allowedOrderQueryParams /
// parseOptionalRFC3339），不共享领域字段。
type AuditListFilter struct {
	// Action 若非空，则精确匹配审计动作（audit_log.action）。取值须为规范文本
	// （1..96，与 validAuditLog 对 Action 的形态校验一致），否则请求在 HTTP 层即被
	// 拒为 400。审计动作随功能演进增长，故只做形态与边界校验、刻意不做枚举白名单。
	Action string
	// ResourceType 若非空，则精确匹配审计资源类型（audit_log.resource_type）。取值
	// 须为规范文本（1..64），否则请求在 HTTP 层即被拒为 400。资源类型同样随功能演进
	// 增长，只做形态与边界校验。
	ResourceType string
	// ActorType 若非空，则按发起方类型过滤。取值必须是 "SYSTEM" 或 "USER"，否则请求
	// 在 HTTP 层即被拒为 400。审计表不存储 actor_type 列——它由 (user_id IS NOT NULL)
	// 派生，故 SQL 侧将该过滤翻译为对 user_id 是否为 NULL 的判定，绝不据此暴露用户身份。
	ActorType string
	// CreatedFrom / CreatedTo 若非 nil，构成对 created_at 的半开区间过滤
	// [CreatedFrom, CreatedTo)。两者都设置时必须 CreatedFrom < CreatedTo。时间戳一律
	// 归一到 UTC。这是合规调查按时间窗取证的规范键。
	CreatedFrom *time.Time
	CreatedTo   *time.Time
}

// IsZero 报告过滤器是否为空（不施加任何过滤）。仓储层据此可完全复用既有的无过滤
// 语义，零值过滤器在 SQL 中等价于全部恒真谓词。
func (filter AuditListFilter) IsZero() bool {
	return filter.Action == "" &&
		filter.ResourceType == "" &&
		filter.ActorType == "" &&
		filter.CreatedFrom == nil &&
		filter.CreatedTo == nil
}

// validAuditListFilter 是防御性后置断言：动作 / 资源类型（若有）须在形态边界内，
// actor_type（若有）须在枚举内，时间区间（若两端都有）须严格前进。服务层在进入
// 仓储前做最终校验，与 HTTP 层解析校验互为纵深。
func validAuditListFilter(filter AuditListFilter) bool {
	if filter.Action != "" && !validBoundedText(filter.Action, 1, 96) {
		return false
	}
	if filter.ResourceType != "" && !validBoundedText(filter.ResourceType, 1, 64) {
		return false
	}
	if filter.ActorType != "" && !validStatus(filter.ActorType, "SYSTEM", "USER") {
		return false
	}
	if filter.CreatedFrom != nil &&
		filter.CreatedTo != nil &&
		!filter.CreatedFrom.Before(*filter.CreatedTo) {
		return false
	}
	return true
}

// auditActionArg / auditResourceTypeArg 把可空的精确文本过滤映射为 SQL 文本参数：
// 空串表示“不过滤”。SQL 侧以 `($n::text = ” OR <col> = $n::text)` 施加，空串命中
// 恒真分支。
func auditActionArg(filter AuditListFilter) string {
	return filter.Action
}

func auditResourceTypeArg(filter AuditListFilter) string {
	return filter.ResourceType
}

// auditActorTypeArg 把可空的发起方类型过滤映射为 SQL 文本参数：空串表示“不过滤”。
// SQL 侧以 `($n::text = ” OR (audit_log.user_id IS NOT NULL) = ($n::text = 'USER'))`
// 施加——空串命中恒真分支；'USER' 要求 user_id 非空；'SYSTEM' 要求 user_id 为空。
// 该翻译与 SELECT 投影中 actor_type 的派生口径 (user_id IS NOT NULL) 完全一致。
func auditActorTypeArg(filter AuditListFilter) string {
	return filter.ActorType
}

// auditCreatedFromArg / auditCreatedToArg 把可空的时间边界映射为 *time.Time SQL 参数：
// nil 表示该边界不过滤。SQL 侧以 `($n::timestamptz IS NULL OR created_at >= $n)` 及
// `< $m` 施加半开区间 [from, to)。
func auditCreatedFromArg(filter AuditListFilter) *time.Time {
	return filter.CreatedFrom
}

func auditCreatedToArg(filter AuditListFilter) *time.Time {
	return filter.CreatedTo
}

// validateAuditListRequest 是审计日志列表端点的请求校验：在共享只读传输校验
// （GET + 空体 + no-store 头）之上，接受 limit / cursor 两个分页参数，外加 action /
// resource_type / actor_type / created_from / created_to 等可选过滤参数；出现任何
// 其它查询参数、或任一参数重复出现，一律 400。
//
// 它刻意不修改、不放宽被其它只读端点共享的严格 validateAdminReadListRequest（后者
// 仅允许 limit / cursor）——过滤能力只在明确支持它的审计端点开启，避免其它端点静默
// 接受并忽略无效过滤参数。分页参数（limit / cursor）的解析口径与 validateOrderListRequest
// 逐字一致。
func validateAuditListRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (ListOptions, AuditListFilter, bool) {
	if !validateAdminReadTransport(writer, request) {
		return ListOptions{}, AuditListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, AuditListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "limit", "cursor", "action", "resource_type", "actor_type", "created_from", "created_to") {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, AuditListFilter{}, false
	}

	var options ListOptions
	if entries, exists := values["limit"]; exists {
		value := entries[0]
		if !isCanonicalPositiveDecimal(value) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, AuditListFilter{}, false
		}
		limit, parseErr := strconv.Atoi(value)
		if parseErr != nil || limit < 1 || limit > 100 {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, AuditListFilter{}, false
		}
		options.Limit = limit
	}
	if entries, exists := values["cursor"]; exists {
		if entries[0] == "" ||
			len(entries[0]) > 128 ||
			entries[0] != strings.TrimSpace(entries[0]) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, AuditListFilter{}, false
		}
		options.After = entries[0]
	}

	filter, ok := parseAuditFilterValues(writer, values)
	if !ok {
		return ListOptions{}, AuditListFilter{}, false
	}
	return options, filter, true
}

// validateAuditExportRequest 是审计日志导出端点的请求校验：在导出专用的传输校验
// （GET + 空体，流式响应头）之上，接受 action / resource_type / actor_type /
// created_from / created_to 等可选过滤参数（导出无 limit / cursor 分页参数）；出现
// 任何其它查询参数、或任一参数重复出现，一律 400。
//
// 导出此前只接受无参数 GET（完全拒绝查询字符串）；改为白名单化既支持过滤，又拒绝
// 未知参数——杜绝把拼写错误的过滤条件静默当作"导出全量"执行（可能导出远超预期、
// 直至硬上界的数据集）。传输校验复用领域无关的 validateAdminPaymentIntentExportTransport
// （纯 GET + 空体 + no-store，绝不看查询串）：它虽以支付意图命名，实为共享的 admin
// 导出传输校验器（发票 / 支付意图导出亦经 validateOrderExportRequest 复用它）——该校验器
// 只含 HTTP 方法 / 请求体 / 响应头逻辑、零支付意图领域细节，与承载领域字段的
// OrderListFilter 不同，故复用它不违背"审计过滤契约独立"原则。
func validateAuditExportRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (AuditListFilter, bool) {
	if !validateAdminPaymentIntentExportTransport(writer, request) {
		return AuditListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return AuditListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "action", "resource_type", "actor_type", "created_from", "created_to") {
		writeAdminReadInvalidRequest(writer)
		return AuditListFilter{}, false
	}
	return parseAuditFilterValues(writer, values)
}

// parseAuditFilterValues 解析已拆分、已白名单化的查询值中的可选过滤字段（action /
// resource_type / actor_type / created_from / created_to）。调用方须已保证每个键至多
// 一个值且键集合合法。action 须为规范文本（1..96）；resource_type 须为规范文本
// （1..64）；actor_type 必须是 "SYSTEM"/"USER"；时间戳必须是严格的 RFC3339，两端都
// 给出时必须构成前进区间 [from, to)。任一非法即写 400 并返回 false。
func parseAuditFilterValues(
	writer http.ResponseWriter,
	values url.Values,
) (AuditListFilter, bool) {
	var filter AuditListFilter
	if entries, exists := values["action"]; exists {
		action := entries[0]
		if !validBoundedText(action, 1, 96) {
			writeAdminReadInvalidRequest(writer)
			return AuditListFilter{}, false
		}
		filter.Action = action
	}
	if entries, exists := values["resource_type"]; exists {
		resourceType := entries[0]
		if !validBoundedText(resourceType, 1, 64) {
			writeAdminReadInvalidRequest(writer)
			return AuditListFilter{}, false
		}
		filter.ResourceType = resourceType
	}
	if entries, exists := values["actor_type"]; exists {
		actorType := entries[0]
		if !validStatus(actorType, "SYSTEM", "USER") {
			writeAdminReadInvalidRequest(writer)
			return AuditListFilter{}, false
		}
		filter.ActorType = actorType
	}
	from, ok := parseOptionalRFC3339(writer, values, "created_from")
	if !ok {
		return AuditListFilter{}, false
	}
	to, ok := parseOptionalRFC3339(writer, values, "created_to")
	if !ok {
		return AuditListFilter{}, false
	}
	if from != nil && to != nil && !from.Before(*to) {
		writeAdminReadInvalidRequest(writer)
		return AuditListFilter{}, false
	}
	filter.CreatedFrom = from
	filter.CreatedTo = to
	return filter, true
}
