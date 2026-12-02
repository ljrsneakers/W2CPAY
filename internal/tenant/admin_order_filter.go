package tenant

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// OrderListFilter 是订单类只读端点（发票列表 / 支付意图列表 / 支付意图导出）可选的
// 服务端过滤条件。零值表示不过滤，端点行为与未引入过滤前完全一致。
//
// 所有过滤都作为附加的 WHERE 谓词施加在授权范围（$1 平台放行 / $2 受限 merchant
// 集合）与 keyset 游标之上，绝不改变 ORDER BY 或游标语义——因此与既有分页完全兼容：
// 过滤谓词跨页稳定，末项键仍是稳定的排他游标。过滤条件从不参与授权范围计算
// （scope-not-from-query）：它只能收窄结果，永远不能拓宽调用方本已授权可见的行集。
type OrderListFilter struct {
	// Status 若非空，则精确匹配发票状态（支付意图端点匹配其当前发票状态）。
	// 取值必须是 invoiceStatusValues 之一，否则请求在 HTTP 层即被拒为 400。
	Status string
	// CreatedFrom / CreatedTo 若非 nil，构成对 created_at 的半开区间过滤
	// [CreatedFrom, CreatedTo)。两者都设置时必须 CreatedFrom < CreatedTo。
	// 时间戳一律归一到 UTC。
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	// ExternalOrderID 若非空，则精确匹配商户侧订单号（支付意图的 external_order_id，
	// 发票端点经其所属支付意图匹配）。取值须为规范文本（已 trim、1..128 字符，
	// 与列 varchar(128) NOT NULL 及建单 btrim/char_length 约束一致），否则请求在
	// HTTP 层即被拒为 400。因 (store_id, external_order_id) 唯一，此过滤高选择性，
	// 是 admin“按商户订单号查这笔订单”的规范键。
	ExternalOrderID string
	// FundingOutcome 若非空，则精确匹配发票结算结果（支付意图端点匹配其当前发票的
	// 结算结果）。取值必须是 fundingOutcomeValues 之一（NONE / PARTIAL / EXACT /
	// OVERPAID，由 DB 约束 ck_invoices_funding_outcome 背书），否则请求在 HTTP 层
	// 即被拒为 400。这是财务对账的规范键——“找出全部 OVERPAID / PARTIAL（少收）的
	// 订单”——语义上刻画收付差异，无需数值区间。与生命周期状态 Status 正交。
	FundingOutcome string
	// ReviewRequired 是三态布尔过滤（nil = 不过滤 / true = 仅需人工审查 / false = 仅
	// 不需人工审查），匹配发票 review_required 列（boolean NOT NULL DEFAULT false，
	// 支付意图端点匹配其当前发票的该列）。这是运营三分类（triage）的规范键——“列出
	// 全部被标记待人工审查的订单”——与状态 / 结算结果正交。HTTP 层只接受规范字面量
	// "true" / "false"，其它（含空串、大小写变体）一律 400。
	ReviewRequired *bool
}

// IsZero 报告过滤器是否为空（不施加任何过滤）。仓储层据此可完全复用既有的无过滤
// 语义，零值过滤器在 SQL 中等价于三个恒真谓词。
func (filter OrderListFilter) IsZero() bool {
	return filter.Status == "" &&
		filter.CreatedFrom == nil &&
		filter.CreatedTo == nil &&
		filter.ExternalOrderID == "" &&
		filter.FundingOutcome == "" &&
		filter.ReviewRequired == nil
}

// validOrderListFilter 是防御性后置断言：状态（若有）须在枚举内，时间区间（若两端
// 都有）须严格前进。服务层在进入仓储前做最终校验，与 HTTP 层解析校验互为纵深。
func validOrderListFilter(filter OrderListFilter) bool {
	if filter.Status != "" &&
		!validStatus(filter.Status, invoiceStatusValues...) {
		return false
	}
	if filter.CreatedFrom != nil &&
		filter.CreatedTo != nil &&
		!filter.CreatedFrom.Before(*filter.CreatedTo) {
		return false
	}
	if filter.ExternalOrderID != "" &&
		!validBoundedText(filter.ExternalOrderID, 1, 128) {
		return false
	}
	if filter.FundingOutcome != "" &&
		!validStatus(filter.FundingOutcome, fundingOutcomeValues...) {
		return false
	}
	return true
}

// statusFilterArg 把可空的状态过滤映射为 SQL 文本参数：空串表示“不过滤”。SQL 侧以
// `($n::text = '' OR <status_col> = $n::text)` 施加，空串命中恒真分支。
func statusFilterArg(filter OrderListFilter) string {
	return filter.Status
}

// createdFromArg / createdToArg 把可空的时间边界映射为 *time.Time SQL 参数：nil 表示
// 该边界不过滤。SQL 侧以 `($n::timestamptz IS NULL OR <created_col> >= $n::timestamptz)`
// 及 `< $m::timestamptz` 施加半开区间 [from, to)。
func createdFromArg(filter OrderListFilter) *time.Time {
	return filter.CreatedFrom
}

func createdToArg(filter OrderListFilter) *time.Time {
	return filter.CreatedTo
}

// externalOrderIDArg 把可空的商户订单号过滤映射为 SQL 文本参数：空串表示“不过滤”。
// SQL 侧以 `($n::text = '' OR intent.external_order_id = $n::text)` 施加，空串命中
// 恒真分支。
func externalOrderIDArg(filter OrderListFilter) string {
	return filter.ExternalOrderID
}

// fundingOutcomeFilterArg 把可空的结算结果过滤映射为 SQL 文本参数：空串表示“不过滤”。
// SQL 侧以 `($n::text = '' OR <funding_outcome_col> = $n::text)` 施加，空串命中恒真
// 分支。支付意图端点匹配 current_invoice.funding_outcome：当前发票为 NULL 时该比较为
// NULL（非真），故有过滤时正确排除“尚无当前发票”的支付意图（与 status 同）。
func fundingOutcomeFilterArg(filter OrderListFilter) string {
	return filter.FundingOutcome
}

// reviewRequiredArg 把三态审查标志映射为可空 *bool SQL 参数：nil 表示“不过滤”。SQL 侧
// 以 `($n::boolean IS NULL OR <review_required_col> = $n::boolean)` 施加，nil 命中恒真
// 分支。支付意图端点匹配 current_invoice.review_required：当前发票为 NULL 时该比较为
// NULL（非真），故有过滤时正确排除“尚无当前发票”的支付意图（与 status/funding_outcome
// 同）。
func reviewRequiredArg(filter OrderListFilter) *bool {
	return filter.ReviewRequired
}

// validateOrderListRequest 是订单类列表端点（发票 / 支付意图）的请求校验：在共享
// 只读传输校验（GET + 空体 + no-store 头）之上，接受 limit / cursor 两个分页参数，
// 外加 status / created_from / created_to / external_order_id / funding_outcome /
// review_required 等可选过滤参数；出现任何其它查询参数、或任一参数重复出现，一律 400。
//
// 它刻意不修改、不放宽被其它 6 个只读端点共享的严格 validateAdminReadListRequest
// （后者仅允许 limit / cursor）——过滤能力只在明确支持它的订单端点开启，避免其它
// 端点静默接受并忽略无效过滤参数。
func validateOrderListRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (ListOptions, OrderListFilter, bool) {
	if !validateAdminReadTransport(writer, request) {
		return ListOptions{}, OrderListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, OrderListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "limit", "cursor", "status", "created_from", "created_to", "external_order_id", "funding_outcome", "review_required") {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, OrderListFilter{}, false
	}

	var options ListOptions
	if entries, exists := values["limit"]; exists {
		value := entries[0]
		if !isCanonicalPositiveDecimal(value) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, OrderListFilter{}, false
		}
		limit, parseErr := strconv.Atoi(value)
		if parseErr != nil || limit < 1 || limit > 100 {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, OrderListFilter{}, false
		}
		options.Limit = limit
	}
	if entries, exists := values["cursor"]; exists {
		if entries[0] == "" ||
			len(entries[0]) > 128 ||
			entries[0] != strings.TrimSpace(entries[0]) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, OrderListFilter{}, false
		}
		options.After = entries[0]
	}

	filter, ok := parseOrderFilterValues(writer, values)
	if !ok {
		return ListOptions{}, OrderListFilter{}, false
	}
	return options, filter, true
}

// validateOrderExportRequest 是订单导出端点的请求校验：在导出专用的传输校验
// （GET + 空体，流式响应头）之上，接受 status / created_from / created_to /
// external_order_id / funding_outcome / review_required 等可选过滤参数（导出无
// limit / cursor 分页参数）；出现任何其它查询参数、或任一参数重复出现，一律 400。
//
// 导出此前完全忽略查询字符串；改为白名单化既支持过滤，又拒绝未知参数——杜绝把拼写
// 错误的过滤条件静默当作“导出全量”执行（可能导出远超预期的数据集）。
func validateOrderExportRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (OrderListFilter, bool) {
	if !validateAdminPaymentIntentExportTransport(writer, request) {
		return OrderListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return OrderListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "status", "created_from", "created_to", "external_order_id", "funding_outcome", "review_required") {
		writeAdminReadInvalidRequest(writer)
		return OrderListFilter{}, false
	}
	return parseOrderFilterValues(writer, values)
}

// allowedOrderQueryParams 报告 values 中每个键都在允许集合内、且每个键恰好出现一次。
func allowedOrderQueryParams(values url.Values, allowed ...string) bool {
	for name, entries := range values {
		permitted := false
		for _, candidate := range allowed {
			if name == candidate {
				permitted = true
				break
			}
		}
		if !permitted || len(entries) != 1 {
			return false
		}
	}
	return true
}

// parseOrderFilterValues 解析已拆分、已白名单化的查询值中的可选过滤字段（status /
// created_from / created_to / external_order_id / funding_outcome / review_required）。
// 调用方须已保证每个键至多一个值且键集合合法。status 必须是 invoiceStatusValues 之一；
// funding_outcome 必须是 fundingOutcomeValues 之一；external_order_id 须为规范文本
// （1..128）；review_required 须为规范字面量 "true"/"false"；时间戳必须是严格的 RFC3339，
// 两端都给出时必须构成前进区间 [from, to)。任一非法即写 400 并返回 false。
func parseOrderFilterValues(
	writer http.ResponseWriter,
	values url.Values,
) (OrderListFilter, bool) {
	var filter OrderListFilter
	if entries, exists := values["status"]; exists {
		status := entries[0]
		if !validStatus(status, invoiceStatusValues...) {
			writeAdminReadInvalidRequest(writer)
			return OrderListFilter{}, false
		}
		filter.Status = status
	}
	from, ok := parseOptionalRFC3339(writer, values, "created_from")
	if !ok {
		return OrderListFilter{}, false
	}
	to, ok := parseOptionalRFC3339(writer, values, "created_to")
	if !ok {
		return OrderListFilter{}, false
	}
	if from != nil && to != nil && !from.Before(*to) {
		writeAdminReadInvalidRequest(writer)
		return OrderListFilter{}, false
	}
	filter.CreatedFrom = from
	filter.CreatedTo = to
	if entries, exists := values["external_order_id"]; exists {
		external := entries[0]
		if !validBoundedText(external, 1, 128) {
			writeAdminReadInvalidRequest(writer)
			return OrderListFilter{}, false
		}
		filter.ExternalOrderID = external
	}
	if entries, exists := values["funding_outcome"]; exists {
		outcome := entries[0]
		if !validStatus(outcome, fundingOutcomeValues...) {
			writeAdminReadInvalidRequest(writer)
			return OrderListFilter{}, false
		}
		filter.FundingOutcome = outcome
	}
	reviewRequired, ok := parseOptionalCanonicalBool(writer, values, "review_required")
	if !ok {
		return OrderListFilter{}, false
	}
	filter.ReviewRequired = reviewRequired
	return filter, true
}

// parseOptionalCanonicalBool 解析一个可选的严格布尔查询参数：不存在返回 (nil, true)；
// 存在时只接受规范字面量 "true" / "false"，其它（含空串、"1"/"0"、大小写变体、含首尾
// 空白）一律 400。刻意不用 strconv.ParseBool——后者接受 1/t/T/TRUE/0/f 等多种形式，
// 与其余过滤参数“只接受单一规范形式”的严格口径不一致。
func parseOptionalCanonicalBool(
	writer http.ResponseWriter,
	values url.Values,
	name string,
) (*bool, bool) {
	entries, exists := values[name]
	if !exists {
		return nil, true
	}
	switch entries[0] {
	case "true":
		value := true
		return &value, true
	case "false":
		value := false
		return &value, true
	default:
		writeAdminReadInvalidRequest(writer)
		return nil, false
	}
}

// parseOptionalRFC3339 解析一个可选的严格 RFC3339 时间戳查询参数：不存在返回
// (nil, true)；存在但空 / 超长 / 含首尾空白 / 非 RFC3339 一律 400。解析结果归一到 UTC。
func parseOptionalRFC3339(
	writer http.ResponseWriter,
	values url.Values,
	name string,
) (*time.Time, bool) {
	entries, exists := values[name]
	if !exists {
		return nil, true
	}
	raw := entries[0]
	if raw == "" || len(raw) > 40 || raw != strings.TrimSpace(raw) {
		writeAdminReadInvalidRequest(writer)
		return nil, false
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return nil, false
	}
	utc := parsed.UTC()
	return &utc, true
}
