package tenant

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// WalletComplianceListFilter 是只读钱包合规检查历史列表端点可选的服务端过滤条件。
// 零值表示不过滤，端点行为与引入过滤前完全一致。合规检查历史无服务端过滤时几乎
// 无法用于合规调查（无法在一个钱包的全部历史核验里定位“哪几次判为 BLACKLISTED”
// 或“某时间窗内的某类核验”），故这些过滤维度是本端点的核心可用性能力，而非锦上
// 添花。
//
// 所有过滤都作为附加的 WHERE 谓词施加在 bounded CTE 内部——即在授权范围
// （$1 平台放行 / $2 受限 merchant 集合，经 authorized_wallet + resolved 解析出父钱包）
// 与 keyset 游标之上，绝不改变 ORDER BY 或游标语义——因此与既有分页完全兼容：过滤
// 谓词跨页稳定，末项键仍是稳定的排他游标。过滤条件从不参与授权范围计算
// （scope-not-from-query）：它只能收窄结果，永远不能拓宽调用方本已授权可见的行集。
//
// 关键不变量：过滤谓词只放在 bounded CTE（对已解析父钱包的合规检查做收窄），绝不
// 上移到外层 SELECT。外层对 resolved（父钱包）做 LEFT JOIN 以区分“父钱包存在但零
// 合规检查（含被过滤后零结果）→ 空列表 200”与“父钱包不存在 / 越权 / 地址歧义
// （无 resolved 行）→ 404”。因此任何过滤都不会把一个存在的钱包错误地变成 404，也
// 不会把 404 掩盖成空列表——过滤绝不改变 404-vs-空的判别。
//
// 本类型刻意独立于订单类 OrderListFilter 与审计类 AuditListFilter：合规检查的过滤
// 维度（result / check_type / checked_at）与订单的生命周期 / 财务维度、审计的动作 /
// 资源类型维度语义不同，共用一个结构会把互不相关的字段强行耦合。三者只共享真正
// 泛用的解析原语（allowedOrderQueryParams / parseOptionalRFC3339），不共享领域字段。
type WalletComplianceListFilter struct {
	// Result 若非空，则精确匹配核验结果（wallet_compliance_checks.result）。取值必须
	// 是 "CLEAR" / "BLACKLISTED" / "UNKNOWN" 之一（由 DB CHECK 约束背书，与
	// validWalletComplianceCheck 对 Result 的枚举校验一致），否则请求在 HTTP 层即被
	// 拒为 400。这是合规调查的高价值键——“找出这个钱包被判为 BLACKLISTED 的核验”。
	Result string
	// CheckType 若非空，则精确匹配核验类型（wallet_compliance_checks.check_type）。
	// 取值必须是 "TETHER_BLACKLIST"（当前唯一枚举值，由 DB CHECK 约束背书），否则
	// 请求在 HTTP 层即被拒为 400。当前虽为单值，但保留为独立过滤维度以便前瞻性地
	// 支持后续新增核验类型时按类型筛选，无需再改动过滤契约。
	CheckType string
	// CheckedFrom / CheckedTo 若非 nil，构成对 checked_at 的半开区间过滤
	// [CheckedFrom, CheckedTo)。两者都设置时必须 CheckedFrom < CheckedTo。时间戳一律
	// 归一到 UTC。这是按核验发生的时间窗取证的规范键。
	CheckedFrom *time.Time
	CheckedTo   *time.Time
}

// IsZero 报告过滤器是否为空（不施加任何过滤）。仓储层据此可完全复用既有的无过滤
// 语义，零值过滤器在 SQL 中等价于全部恒真谓词。
func (filter WalletComplianceListFilter) IsZero() bool {
	return filter.Result == "" &&
		filter.CheckType == "" &&
		filter.CheckedFrom == nil &&
		filter.CheckedTo == nil
}

// validWalletComplianceListFilter 是防御性后置断言：result / check_type（若有）须在
// 枚举内，时间区间（若两端都有）须严格前进。服务层在进入仓储前做最终校验，与 HTTP
// 层解析校验互为纵深。
func validWalletComplianceListFilter(filter WalletComplianceListFilter) bool {
	if filter.Result != "" &&
		!validStatus(filter.Result, "CLEAR", "BLACKLISTED", "UNKNOWN") {
		return false
	}
	if filter.CheckType != "" &&
		!validStatus(filter.CheckType, "TETHER_BLACKLIST") {
		return false
	}
	if filter.CheckedFrom != nil &&
		filter.CheckedTo != nil &&
		!filter.CheckedFrom.Before(*filter.CheckedTo) {
		return false
	}
	return true
}

// complianceResultArg / complianceCheckTypeArg 把可空的精确文本过滤映射为 SQL 文本
// 参数：空串表示“不过滤”。SQL 侧以 `($n::text = '' OR <col> = $n::text)` 施加，空串
// 命中恒真分支。它们分别绑定 $8（cc.result）与 $9（cc.check_type）。
func complianceResultArg(filter WalletComplianceListFilter) string {
	return filter.Result
}

func complianceCheckTypeArg(filter WalletComplianceListFilter) string {
	return filter.CheckType
}

// complianceCheckedFromArg / complianceCheckedToArg 把可空的时间边界映射为 *time.Time
// SQL 参数：nil 表示该边界不过滤。SQL 侧以 `($n::timestamptz IS NULL OR cc.checked_at
// >= $n)`（$10）及 `< $m`（$11）施加半开区间 [from, to)。
func complianceCheckedFromArg(filter WalletComplianceListFilter) *time.Time {
	return filter.CheckedFrom
}

func complianceCheckedToArg(filter WalletComplianceListFilter) *time.Time {
	return filter.CheckedTo
}

// validateComplianceListRequest 是钱包合规检查历史列表端点的请求校验：在共享只读传输
// 校验（GET + 空体 + no-store 头）之上，接受 limit / cursor 两个分页参数，外加 result /
// check_type / checked_from / checked_to 等可选过滤参数；出现任何其它查询参数、或任一
// 参数重复出现，一律 400。它只处理查询参数，绝不触碰路径参数（merchant_no / address）
// ——后者仍由处理器经 r.PathValue 提取并单独形态校验。
//
// 它刻意不修改、不放宽被其它只读端点共享的严格 validateAdminReadListRequest（后者仅
// 允许 limit / cursor）——过滤能力只在明确支持它的合规检查端点开启，避免其它端点静默
// 接受并忽略无效过滤参数。分页参数（limit / cursor）的解析口径与 validateAuditListRequest
// 逐字一致。
func validateComplianceListRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (ListOptions, WalletComplianceListFilter, bool) {
	if !validateAdminReadTransport(writer, request) {
		return ListOptions{}, WalletComplianceListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, WalletComplianceListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "limit", "cursor", "result", "check_type", "checked_from", "checked_to") {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, WalletComplianceListFilter{}, false
	}

	var options ListOptions
	if entries, exists := values["limit"]; exists {
		value := entries[0]
		if !isCanonicalPositiveDecimal(value) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, WalletComplianceListFilter{}, false
		}
		limit, parseErr := strconv.Atoi(value)
		if parseErr != nil || limit < 1 || limit > 100 {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, WalletComplianceListFilter{}, false
		}
		options.Limit = limit
	}
	if entries, exists := values["cursor"]; exists {
		if entries[0] == "" ||
			len(entries[0]) > 128 ||
			entries[0] != strings.TrimSpace(entries[0]) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, WalletComplianceListFilter{}, false
		}
		options.After = entries[0]
	}

	filter, ok := parseComplianceFilterValues(writer, values)
	if !ok {
		return ListOptions{}, WalletComplianceListFilter{}, false
	}
	return options, filter, true
}

// parseComplianceFilterValues 解析已拆分、已白名单化的查询值中的可选过滤字段（result /
// check_type / checked_from / checked_to）。调用方须已保证每个键至多一个值且键集合
// 合法。result 必须是 "CLEAR"/"BLACKLISTED"/"UNKNOWN"；check_type 必须是
// "TETHER_BLACKLIST"；时间戳必须是严格的 RFC3339，两端都给出时必须构成前进区间
// [from, to)。任一非法即写 400 并返回 false。
func parseComplianceFilterValues(
	writer http.ResponseWriter,
	values url.Values,
) (WalletComplianceListFilter, bool) {
	var filter WalletComplianceListFilter
	if entries, exists := values["result"]; exists {
		result := entries[0]
		if !validStatus(result, "CLEAR", "BLACKLISTED", "UNKNOWN") {
			writeAdminReadInvalidRequest(writer)
			return WalletComplianceListFilter{}, false
		}
		filter.Result = result
	}
	if entries, exists := values["check_type"]; exists {
		checkType := entries[0]
		if !validStatus(checkType, "TETHER_BLACKLIST") {
			writeAdminReadInvalidRequest(writer)
			return WalletComplianceListFilter{}, false
		}
		filter.CheckType = checkType
	}
	from, ok := parseOptionalRFC3339(writer, values, "checked_from")
	if !ok {
		return WalletComplianceListFilter{}, false
	}
	to, ok := parseOptionalRFC3339(writer, values, "checked_to")
	if !ok {
		return WalletComplianceListFilter{}, false
	}
	if from != nil && to != nil && !from.Before(*to) {
		writeAdminReadInvalidRequest(writer)
		return WalletComplianceListFilter{}, false
	}
	filter.CheckedFrom = from
	filter.CheckedTo = to
	return filter, true
}
