package tenant

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// RateQuoteListFilter 是只读全局报价台账端点（列表 / 导出）可选的服务端过滤条件。
// 零值表示不过滤，端点行为与引入过滤前完全一致。报价台账无服务端过滤时几乎无法用于
// 定价审计与对账（无法按计价币种 / 支付资产 / 来源 / 时间窗 / 是否已被发票消费定位一批
// 报价），故这些过滤维度是报价台账端点的核心可用性能力，而非锦上添花。
//
// 所有过滤都作为附加的 WHERE 谓词施加在 keyset 游标（内部 id 降序）之上，绝不改变
// ORDER BY 或游标语义——因此与既有分页完全兼容：过滤谓词跨页稳定，末项键仍是稳定的
// 排他游标。报价台账是平台级全局观测数据（无 merchant 维度），过滤条件从不参与授权范围
// 计算（scope-not-from-query）：它只能收窄结果，永远不能拓宽调用方本已授权（平台范围
// setting.read）可见的行集。
//
// 本类型刻意独立于订单类 OrderListFilter 与审计类 AuditListFilter：报价的过滤维度
// （pricing_currency_code / payment_network / payment_asset_code / source_name /
// consumed）与订单的生命周期 / 财务维度、审计的动作 / 资源类型维度语义均不同，共用一个
// 结构会把互不相关的字段强行耦合。三者只共享真正泛用的解析原语
// （allowedOrderQueryParams / parseOptionalRFC3339 / parseOptionalCanonicalBool），
// 不共享领域字段。
type RateQuoteListFilter struct {
	// PricingCurrencyCode 若非空，则精确匹配报价的计价币种码（经关联 currencies.code）。
	// 取值须为规范币种码（1..20，仅大写字母与数字，与 validPricingCurrencyCode 一致），
	// 否则请求在 HTTP 层即被拒为 400。这是"某法币的全部报价"的规范键。
	PricingCurrencyCode string
	// PaymentNetwork 若非空，则精确匹配报价支付资产所在链网络（经关联 chain_assets.network）。
	// 取值须为规范文本（1..20），否则请求在 HTTP 层即被拒为 400。网络码在库中恒大写，
	// 故小写输入会精确匹配落空（返回空集）——形态校验只保证边界，不做大小写归一。
	PaymentNetwork string
	// PaymentAssetCode 若非空，则精确匹配报价支付资产码（经关联 chain_assets.asset_code）。
	// 取值须为规范文本（1..20），否则请求在 HTTP 层即被拒为 400。
	PaymentAssetCode string
	// SourceName 若非空，则精确匹配报价来源名（exchange_rate_quotes.source_name）。取值
	// 须为规范文本（1..80，与列 varchar(80) 及 validRateQuote 对 SourceName 的形态校验
	// 一致），否则请求在 HTTP 层即被拒为 400。这是"某汇率来源产出的全部报价"的规范键。
	SourceName string
	// CreatedFrom / CreatedTo 若非 nil，构成对 created_at 的半开区间过滤
	// [CreatedFrom, CreatedTo)。两者都设置时必须 CreatedFrom < CreatedTo。时间戳一律
	// 归一到 UTC。这是按时间窗取证 / 对账的规范键。
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	// Consumed 是三态布尔过滤（nil = 不过滤 / true = 仅已被发票消费 / false = 仅未消费），
	// 匹配报价的 consumed_at 列是否非空（报价在被发票锁定前 consumed_at 为 NULL）。这是
	// 运营三分类的规范键——"列出全部尚未被任何发票消费的报价"或"全部已锁定的报价"。HTTP
	// 层只接受规范字面量 "true" / "false"，其它（含空串、大小写变体）一律 400。
	Consumed *bool
}

// IsZero 报告过滤器是否为空（不施加任何过滤）。仓储层据此可完全复用既有的无过滤语义，
// 零值过滤器在 SQL 中等价于全部恒真谓词。
func (filter RateQuoteListFilter) IsZero() bool {
	return filter.PricingCurrencyCode == "" &&
		filter.PaymentNetwork == "" &&
		filter.PaymentAssetCode == "" &&
		filter.SourceName == "" &&
		filter.CreatedFrom == nil &&
		filter.CreatedTo == nil &&
		filter.Consumed == nil
}

// validRateQuoteListFilter 是防御性后置断言：币种码 / 网络 / 资产码 / 来源名（若有）
// 须在各自形态边界内，时间区间（若两端都有）须严格前进。服务层在进入仓储前做最终校验，
// 与 HTTP 层解析校验互为纵深。
func validRateQuoteListFilter(filter RateQuoteListFilter) bool {
	if filter.PricingCurrencyCode != "" &&
		!validPricingCurrencyCode(filter.PricingCurrencyCode) {
		return false
	}
	if filter.PaymentNetwork != "" && !validBoundedText(filter.PaymentNetwork, 1, 20) {
		return false
	}
	if filter.PaymentAssetCode != "" && !validBoundedText(filter.PaymentAssetCode, 1, 20) {
		return false
	}
	if filter.SourceName != "" && !validBoundedText(filter.SourceName, 1, 80) {
		return false
	}
	if filter.CreatedFrom != nil &&
		filter.CreatedTo != nil &&
		!filter.CreatedFrom.Before(*filter.CreatedTo) {
		return false
	}
	return true
}

// rateQuotePricingCurrencyCodeArg / rateQuotePaymentNetworkArg /
// rateQuotePaymentAssetCodeArg / rateQuoteSourceNameArg 把可空的精确文本过滤映射为
// SQL 文本参数：空串表示"不过滤"。SQL 侧以 `($n::text = '' OR <col> = $n::text)` 施加，
// 空串命中恒真分支。
func rateQuotePricingCurrencyCodeArg(filter RateQuoteListFilter) string {
	return filter.PricingCurrencyCode
}

func rateQuotePaymentNetworkArg(filter RateQuoteListFilter) string {
	return filter.PaymentNetwork
}

func rateQuotePaymentAssetCodeArg(filter RateQuoteListFilter) string {
	return filter.PaymentAssetCode
}

func rateQuoteSourceNameArg(filter RateQuoteListFilter) string {
	return filter.SourceName
}

// rateQuoteCreatedFromArg / rateQuoteCreatedToArg 把可空的时间边界映射为 *time.Time
// SQL 参数：nil 表示该边界不过滤。SQL 侧以 `($n::timestamptz IS NULL OR created_at >= $n)`
// 及 `< $m` 施加半开区间 [from, to)。
func rateQuoteCreatedFromArg(filter RateQuoteListFilter) *time.Time {
	return filter.CreatedFrom
}

func rateQuoteCreatedToArg(filter RateQuoteListFilter) *time.Time {
	return filter.CreatedTo
}

// rateQuoteConsumedArg 把三态消费标志映射为可空 *bool SQL 参数：nil 表示"不过滤"。SQL
// 侧以 `($n::boolean IS NULL OR (quote.consumed_at IS NOT NULL) = $n::boolean)` 施加，
// nil 命中恒真分支；true 要求 consumed_at 非空；false 要求 consumed_at 为空。该翻译与
// RateQuote.ConsumedAt 可空语义（NULL = 未消费）完全一致。
func rateQuoteConsumedArg(filter RateQuoteListFilter) *bool {
	return filter.Consumed
}

// validateRateQuoteListRequest 是报价台账列表端点的请求校验：在共享只读传输校验
// （GET + 空体 + no-store 头）之上，接受 limit / cursor 两个分页参数，外加
// pricing_currency_code / payment_network / payment_asset_code / source_name /
// created_from / created_to / consumed 等可选过滤参数；出现任何其它查询参数、或任一
// 参数重复出现，一律 400。
//
// 它刻意不修改、不放宽被其它只读端点共享的严格 validateAdminReadListRequest（后者仅
// 允许 limit / cursor）——过滤能力只在明确支持它的报价台账端点开启，避免其它端点静默
// 接受并忽略无效过滤参数。分页参数（limit / cursor）的解析口径与 validateOrderListRequest
// 逐字一致。
func validateRateQuoteListRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (ListOptions, RateQuoteListFilter, bool) {
	if !validateAdminReadTransport(writer, request) {
		return ListOptions{}, RateQuoteListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, RateQuoteListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "limit", "cursor", "pricing_currency_code", "payment_network", "payment_asset_code", "source_name", "created_from", "created_to", "consumed") {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, RateQuoteListFilter{}, false
	}

	var options ListOptions
	if entries, exists := values["limit"]; exists {
		value := entries[0]
		if !isCanonicalPositiveDecimal(value) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, RateQuoteListFilter{}, false
		}
		limit, parseErr := strconv.Atoi(value)
		if parseErr != nil || limit < 1 || limit > 100 {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, RateQuoteListFilter{}, false
		}
		options.Limit = limit
	}
	if entries, exists := values["cursor"]; exists {
		if entries[0] == "" ||
			len(entries[0]) > 128 ||
			entries[0] != strings.TrimSpace(entries[0]) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, RateQuoteListFilter{}, false
		}
		options.After = entries[0]
	}

	filter, ok := parseRateQuoteFilterValues(writer, values)
	if !ok {
		return ListOptions{}, RateQuoteListFilter{}, false
	}
	return options, filter, true
}

// validateRateQuoteExportRequest 是报价台账导出端点的请求校验：在导出专用的传输校验
// （GET + 空体，流式响应头）之上，接受 pricing_currency_code / payment_network /
// payment_asset_code / source_name / created_from / created_to / consumed 等可选过滤
// 参数（导出无 limit / cursor 分页参数）；出现任何其它查询参数、或任一参数重复出现，
// 一律 400。
//
// 导出对查询串采取白名单化：既支持过滤，又拒绝未知参数——杜绝把拼写错误的过滤条件
// 静默当作"导出全量"执行（可能导出远超预期、直至硬上界的数据集）。传输校验复用领域
// 无关的 validateAdminPaymentIntentExportTransport（纯 GET + 空体 + no-store，绝不看
// 查询串）：它虽以支付意图命名，实为共享的 admin 导出传输校验器（发票 / 支付意图 /
// 审计导出亦复用它）——该校验器只含 HTTP 方法 / 请求体 / 响应头逻辑、零领域细节，故
// 复用它不违背"报价过滤契约独立"原则。
func validateRateQuoteExportRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (RateQuoteListFilter, bool) {
	if !validateAdminPaymentIntentExportTransport(writer, request) {
		return RateQuoteListFilter{}, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return RateQuoteListFilter{}, false
	}
	if !allowedOrderQueryParams(values, "pricing_currency_code", "payment_network", "payment_asset_code", "source_name", "created_from", "created_to", "consumed") {
		writeAdminReadInvalidRequest(writer)
		return RateQuoteListFilter{}, false
	}
	return parseRateQuoteFilterValues(writer, values)
}

// parseRateQuoteFilterValues 解析已拆分、已白名单化的查询值中的可选过滤字段
// （pricing_currency_code / payment_network / payment_asset_code / source_name /
// created_from / created_to / consumed）。调用方须已保证每个键至多一个值且键集合合法。
// pricing_currency_code 须为规范币种码（1..20 大写字母数字）；payment_network /
// payment_asset_code 须为规范文本（1..20）；source_name 须为规范文本（1..80）；
// consumed 须为规范字面量 "true"/"false"；时间戳必须是严格的 RFC3339，两端都给出时
// 必须构成前进区间 [from, to)。任一非法即写 400 并返回 false。
func parseRateQuoteFilterValues(
	writer http.ResponseWriter,
	values url.Values,
) (RateQuoteListFilter, bool) {
	var filter RateQuoteListFilter
	if entries, exists := values["pricing_currency_code"]; exists {
		code := entries[0]
		if !validPricingCurrencyCode(code) {
			writeAdminReadInvalidRequest(writer)
			return RateQuoteListFilter{}, false
		}
		filter.PricingCurrencyCode = code
	}
	if entries, exists := values["payment_network"]; exists {
		network := entries[0]
		if !validBoundedText(network, 1, 20) {
			writeAdminReadInvalidRequest(writer)
			return RateQuoteListFilter{}, false
		}
		filter.PaymentNetwork = network
	}
	if entries, exists := values["payment_asset_code"]; exists {
		asset := entries[0]
		if !validBoundedText(asset, 1, 20) {
			writeAdminReadInvalidRequest(writer)
			return RateQuoteListFilter{}, false
		}
		filter.PaymentAssetCode = asset
	}
	if entries, exists := values["source_name"]; exists {
		source := entries[0]
		if !validBoundedText(source, 1, 80) {
			writeAdminReadInvalidRequest(writer)
			return RateQuoteListFilter{}, false
		}
		filter.SourceName = source
	}
	from, ok := parseOptionalRFC3339(writer, values, "created_from")
	if !ok {
		return RateQuoteListFilter{}, false
	}
	to, ok := parseOptionalRFC3339(writer, values, "created_to")
	if !ok {
		return RateQuoteListFilter{}, false
	}
	if from != nil && to != nil && !from.Before(*to) {
		writeAdminReadInvalidRequest(writer)
		return RateQuoteListFilter{}, false
	}
	filter.CreatedFrom = from
	filter.CreatedTo = to
	consumed, ok := parseOptionalCanonicalBool(writer, values, "consumed")
	if !ok {
		return RateQuoteListFilter{}, false
	}
	filter.Consumed = consumed
	return filter, true
}
