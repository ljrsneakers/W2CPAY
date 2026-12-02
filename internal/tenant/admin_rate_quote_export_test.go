package tenant

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const adminRateQuoteExportPath = "/api/admin/v1/rate-quotes/export"

// adminRateQuoteExporterFake 是流式导出处理器的边界替身：按序对每个配置项调用 emit，然后
// 返回配置的 err。三种模式合一：
//   - items 空 + err!=nil：产出第一行前失败（映射为 HTTP 错误码）；
//   - items 非空 + err==nil：正常流式；
//   - items 非空 + err!=nil：流式中途失败（处理器应中断连接）。
type adminRateQuoteExporterFake struct {
	items     []RateQuote
	err       error
	calls     int
	gotAuth   *auth.Authorization
	gotFilter RateQuoteListFilter
}

func (fake *adminRateQuoteExporterFake) Export(
	_ context.Context,
	authorization *auth.Authorization,
	filter RateQuoteListFilter,
	emit func(RateQuote) error,
) error {
	fake.calls++
	fake.gotAuth = authorization
	fake.gotFilter = filter
	for index := range fake.items {
		if err := emit(fake.items[index]); err != nil {
			return err
		}
	}
	return fake.err
}

// rateQuoteExportRepositoryFake 在内存数据集上模拟 listRateQuotesSQL 的 keyset 分批语义
// （内部 id DESC、游标严格取更小 id 的行），每行配一个 encodeRateQuoteCursor 生成的
// 不透明令牌——用于在真实 AdminRateQuoteExportService 上验证分批循环、硬上界与游标前进。
// entries 必须按 id 降序排列（entries[0] 为最大 id / 最新），与 exportSampleRateQuoteBatch
// 的产出一致。
type rateQuoteExportRepositoryFake struct {
	entries   []RateQuote
	ids       []string
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotFilter RateQuoteListFilter
}

func (fake *rateQuoteExportRepositoryFake) ListRateQuotes(
	_ context.Context,
	scope AuthorizationScope,
	cursor rateQuoteCursor,
	fetchLimit int,
	filter RateQuoteListFilter,
) ([]rateQuoteRow, error) {
	fake.calls++
	fake.gotScope = scope
	fake.gotFilter = filter
	if fake.err != nil {
		return nil, fake.err
	}
	start := 0
	if cursor.present {
		start = len(fake.entries)
		for index := range fake.entries {
			position := rateQuoteCursor{present: true, id: fake.ids[index]}
			if rateQuoteCursorAdvanced(position, cursor) {
				start = index
				break
			}
		}
	}
	rows := make([]rateQuoteRow, 0, fetchLimit)
	for index := start; index < len(fake.entries) && len(rows) < fetchLimit; index++ {
		rows = append(rows, rateQuoteRow{
			entry:  fake.entries[index],
			cursor: encodeRateQuoteCursor(fake.ids[index]),
		})
	}
	return rows, nil
}

// rateQuoteExportNonAdvancingRepositoryFake 无论收到什么游标都返回一个"满批"、且最后一行
// keyset 位置固定不变的批次——模拟异常仓储 keyset 不前进，用于验证服务层的严格前进守卫会
// 硬失败兜底而非无界循环 / 重复输出。
type rateQuoteExportNonAdvancingRepositoryFake struct {
	calls int
}

func (fake *rateQuoteExportNonAdvancingRepositoryFake) ListRateQuotes(
	_ context.Context,
	_ AuthorizationScope,
	_ rateQuoteCursor,
	fetchLimit int,
	_ RateQuoteListFilter,
) ([]rateQuoteRow, error) {
	fake.calls++
	entry := adminRateQuoteReadSample()
	fixedID := exportTestRateQuoteID(0)
	rows := make([]rateQuoteRow, fetchLimit)
	for index := range rows {
		rows[index] = rateQuoteRow{
			entry:  entry,
			cursor: encodeRateQuoteCursor(fixedID),
		}
	}
	return rows, nil
}

// exportTestRateQuoteID 把序号编码为合法且按字典序稳定的规范小写 UUID：固定 8-4-4-4 前缀
// （保留 uuid v7 版本位 '7' 与 RFC4122 变体位 '8'），仅末段随序号变化——12 位十进制定宽
// 左填 '0'（十进制数字均为合法十六进制）。定宽 → 字典序等于数值序，便于构造严格 DESC id。
func exportTestRateQuoteID(sequence int) string {
	return fmt.Sprintf("018f5a3c-1b2d-7e4f-8a90-%012d", sequence)
}

// exportSampleRateQuoteBatch 生成 n 条按内部 id 严格降序（entries[0] id 最大 / 最新）、
// quote_no 唯一的样本报价，entry 与 id 并列返回。id 单键即可稳定 keyset DESC 排序。
func exportSampleRateQuoteBatch(n int) ([]RateQuote, []string) {
	entries := make([]RateQuote, n)
	ids := make([]string, n)
	for index := 0; index < n; index++ {
		entry := adminRateQuoteReadSample()
		entry.QuoteNo = fmt.Sprintf("QT-2026-%04d", index)
		entries[index] = entry
		// id 降序：index 0 最大（最新），index n-1 最小。
		ids[index] = exportTestRateQuoteID(n - 1 - index)
	}
	return entries, ids
}

func newAdminRateQuoteExportTestHandler(
	t *testing.T,
	exporter AdminRateQuoteExporter,
	principals auth.AdminRequestPrincipalProvider,
) *AdminRateQuoteExportHTTPHandler {
	t.Helper()
	handler, err := NewAdminRateQuoteExportHTTPHandler(
		exporter,
		principals,
		AdminReadHTTPOptions{OperationTimeout: time.Second},
	)
	if err != nil {
		t.Fatalf("construct rate quote export handler: %v", err)
	}
	return handler
}

// assertRateQuoteExportNDJSONHasNoLeak 校验导出的每行 NDJSON 绝不含任何内部标识或未授权
// 载荷。RateQuote 类型本身即白名单（结构体根本不含这些字段），此断言防未来结构漂移。
func assertRateQuoteExportNDJSONHasNoLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "pricing_currency_id", "rate_pair_id", "payment_chain_asset_id",
		"source_rates", "merchant_id", "merchant_no", "store_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("export leaked %q: %s", leak, body)
		}
	}
}

func TestAdminRateQuoteExportHTTPStreamsNDJSON(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	first := adminRateQuoteReadSample()
	first.QuoteNo = "QT-2026-0001"
	second := adminRateQuoteReadSample()
	second.QuoteNo = "QT-2026-0002"
	third := adminRateQuoteReadSample()
	third.QuoteNo = "QT-2026-0003"
	exporter := &adminRateQuoteExporterFake{items: []RateQuote{first, second, third}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminRateQuoteExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportRateQuotes(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("Content-Type=%q want application/x-ndjson; charset=utf-8", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	if exporter.calls != 1 || exporter.gotAuth != authorization {
		t.Fatalf("exporter call mismatch: %#v", exporter)
	}

	body := recorder.Body.String()
	assertRateQuoteExportNDJSONHasNoLeak(t, body)
	lines := splitNDJSONLines(body)
	if len(lines) != 3 {
		t.Fatalf("want 3 NDJSON lines, got %d: %q", len(lines), body)
	}
	wantQuoteNos := []string{"QT-2026-0001", "QT-2026-0002", "QT-2026-0003"}
	for index, line := range lines {
		var entry struct {
			QuoteNo             string `json:"quote_no"`
			PricingCurrencyCode string `json:"pricing_currency_code"`
			PaymentNetwork      string `json:"payment_network"`
			PaymentAssetCode    string `json:"payment_asset_code"`
			Rate                string `json:"rate"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d not valid JSON: %v (%q)", index, err, line)
		}
		if entry.QuoteNo != wantQuoteNos[index] ||
			entry.PricingCurrencyCode != "USD" ||
			entry.PaymentNetwork != "ETHEREUM" ||
			entry.PaymentAssetCode != "USDT" ||
			entry.Rate != "0.999500000000000000" {
			t.Fatalf("line %d unexpected: %#v", index, entry)
		}
	}
}

func TestAdminRateQuoteExportHTTPServiceErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"forbidden", ErrForbidden, http.StatusForbidden},
		{"not found", ErrNotFound, http.StatusNotFound},
		{"invalid", ErrInvalidRequest, http.StatusBadRequest},
		{"unavailable", ErrUnavailable, http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exporter := &adminRateQuoteExporterFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: adminCurrencyReadTestAuthorization(t),
				},
			}
			handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(http.MethodGet, adminRateQuoteExportPath, nil)
			recorder := httptest.NewRecorder()
			handler.ExportRateQuotes(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if exporter.calls != 1 {
				t.Fatalf("exporter calls=%d want 1", exporter.calls)
			}
		})
	}
}

func TestAdminRateQuoteExportHTTPDependencyUnavailable(t *testing.T) {
	exporter := &adminRateQuoteExporterFake{}
	principals := &adminReadPrincipalProviderFake{err: ErrUnavailable}
	handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminRateQuoteExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportRateQuotes(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want 503 body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 0 {
		t.Fatalf("exporter unexpectedly invoked: calls=%d", exporter.calls)
	}
}

func TestAdminRateQuoteExportHTTPRejectsBadTransport(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		want   int
	}{
		{"wrong method", http.MethodPost, adminRateQuoteExportPath, http.StatusMethodNotAllowed},
		{"pagination param rejected on export", http.MethodGet, adminRateQuoteExportPath + "?limit=10", http.StatusBadRequest},
		{"cursor param rejected on export", http.MethodGet, adminRateQuoteExportPath + "?cursor=abc", http.StatusBadRequest},
		{"unknown query param rejected", http.MethodGet, adminRateQuoteExportPath + "?foo=bar", http.StatusBadRequest},
		{"repeated filter param rejected", http.MethodGet, adminRateQuoteExportPath + "?source_name=a&source_name=b", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exporter := &adminRateQuoteExporterFake{}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: adminCurrencyReadTestAuthorization(t),
				},
			}
			handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(c.method, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.ExportRateQuotes(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if c.want == http.StatusMethodNotAllowed {
				if allow := recorder.Header().Get("Allow"); allow != http.MethodGet {
					t.Fatalf("Allow=%q want GET", allow)
				}
			}
			if exporter.calls != 0 || principals.calls != 0 {
				t.Fatalf("bad transport reached service: exporter=%d principals=%d", exporter.calls, principals.calls)
			}
		})
	}
}

// 导出端点须把合法过滤参数解析后原样透传给导出器（与列表端点同款七维过滤），导出器据此在
// 平台范围 setting.read 内收窄归档子集。此处以导出器替身捕获透传的 filter，断言解析口径。
func TestAdminRateQuoteExportHTTPForwardsFilters(t *testing.T) {
	exporter := &adminRateQuoteExporterFake{items: []RateQuote{adminRateQuoteReadSample()}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)},
	}
	handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

	target := adminRateQuoteExportPath +
		"?pricing_currency_code=USD" +
		"&payment_network=ETHEREUM" +
		"&payment_asset_code=USDT" +
		"&source_name=Coinbase" +
		"&created_from=2026-01-01T00:00:00Z" +
		"&created_to=2026-02-01T00:00:00Z" +
		"&consumed=false"
	request := httptest.NewRequest(http.MethodGet, target, nil)
	recorder := httptest.NewRecorder()
	handler.ExportRateQuotes(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 1 {
		t.Fatalf("exporter calls=%d want 1", exporter.calls)
	}
	got := exporter.gotFilter
	if got.PricingCurrencyCode != "USD" || got.PaymentNetwork != "ETHEREUM" ||
		got.PaymentAssetCode != "USDT" || got.SourceName != "Coinbase" {
		t.Fatalf("forwarded text filter mismatch: %#v", got)
	}
	if got.CreatedFrom == nil ||
		!got.CreatedFrom.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("forwarded created_from mismatch: %#v", got.CreatedFrom)
	}
	if got.CreatedTo == nil ||
		!got.CreatedTo.Equal(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("forwarded created_to mismatch: %#v", got.CreatedTo)
	}
	if got.Consumed == nil || *got.Consumed != false {
		t.Fatalf("forwarded consumed tri-state mismatch: %#v", got.Consumed)
	}
}

// 无任何查询参数时导出器须收到零值过滤器（导出全量，行为与引入过滤前逐字一致）。
func TestAdminRateQuoteExportHTTPForwardsZeroFilterByDefault(t *testing.T) {
	exporter := &adminRateQuoteExporterFake{items: []RateQuote{adminRateQuoteReadSample()}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)},
	}
	handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminRateQuoteExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportRateQuotes(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 1 {
		t.Fatalf("exporter calls=%d want 1", exporter.calls)
	}
	if !exporter.gotFilter.IsZero() {
		t.Fatalf("want zero filter, got %#v", exporter.gotFilter)
	}
}

// 非法过滤参数必须先于导出器与主体解析被拒为 400（绝不进入流式路径，principals.calls==0）。
func TestAdminRateQuoteExportHTTPRejectsInvalidFilters(t *testing.T) {
	cases := []struct {
		name   string
		target string
	}{
		{"blank pricing_currency_code", adminRateQuoteExportPath + "?pricing_currency_code="},
		{"lowercase pricing_currency_code", adminRateQuoteExportPath + "?pricing_currency_code=usd"},
		{"pricing_currency_code too long", adminRateQuoteExportPath + "?pricing_currency_code=" + strings.Repeat("A", 21)},
		{"blank payment_network", adminRateQuoteExportPath + "?payment_network="},
		{"payment_network too long", adminRateQuoteExportPath + "?payment_network=" + strings.Repeat("N", 21)},
		{"blank payment_asset_code", adminRateQuoteExportPath + "?payment_asset_code="},
		{"blank source_name", adminRateQuoteExportPath + "?source_name="},
		{"source_name too long", adminRateQuoteExportPath + "?source_name=" + strings.Repeat("s", 81)},
		{"bad consumed", adminRateQuoteExportPath + "?consumed=yes"},
		{"uppercase consumed", adminRateQuoteExportPath + "?consumed=TRUE"},
		{"malformed created_from", adminRateQuoteExportPath + "?created_from=2026-01-01"},
		{"reversed interval", adminRateQuoteExportPath + "?created_from=2026-02-01T00:00:00Z&created_to=2026-01-01T00:00:00Z"},
		{"equal interval", adminRateQuoteExportPath + "?created_from=2026-01-01T00:00:00Z&created_to=2026-01-01T00:00:00Z"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exporter := &adminRateQuoteExporterFake{}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)},
			}
			handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(http.MethodGet, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.ExportRateQuotes(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if exporter.calls != 0 || principals.calls != 0 {
				t.Fatalf("invalid filter reached service: exporter=%d principals=%d", exporter.calls, principals.calls)
			}
		})
	}
}

func TestAdminRateQuoteExportHTTPMidStreamErrorAborts(t *testing.T) {
	exporter := &adminRateQuoteExporterFake{
		items: []RateQuote{adminRateQuoteReadSample()},
		err:   ErrUnavailable, // 首行已发出后才失败
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminCurrencyReadTestAuthorization(t),
		},
	}
	handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminRateQuoteExportPath, nil)
	recorder := httptest.NewRecorder()

	defer func() {
		if got := recover(); got != http.ErrAbortHandler {
			t.Fatalf("want panic http.ErrAbortHandler, got %v", got)
		}
	}()
	handler.ExportRateQuotes(recorder, request)
	t.Fatal("handler returned without panicking on mid-stream error")
}

func TestAdminRateQuoteExportHTTPZeroRowsIsEmpty200(t *testing.T) {
	exporter := &adminRateQuoteExporterFake{} // 零行、无错误
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminCurrencyReadTestAuthorization(t),
		},
	}
	handler := newAdminRateQuoteExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminRateQuoteExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportRateQuotes(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d want 200 body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("Content-Type=%q want application/x-ndjson; charset=utf-8", got)
	}
	if lines := splitNDJSONLines(recorder.Body.String()); len(lines) != 0 {
		t.Fatalf("want empty body, got %d lines: %q", len(lines), recorder.Body.String())
	}
}

func TestAdminRateQuoteExportHTTPRejectsInvalidConfig(t *testing.T) {
	principals := &adminReadPrincipalProviderFake{}
	exporter := &adminRateQuoteExporterFake{}
	cases := []struct {
		name     string
		exporter AdminRateQuoteExporter
		provider auth.AdminRequestPrincipalProvider
		timeout  time.Duration
	}{
		{"nil exporter", nil, principals, time.Second},
		{"nil principals", exporter, nil, time.Second},
		{"zero timeout", exporter, principals, 0},
		{"sub-millisecond timeout", exporter, principals, time.Microsecond},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := NewAdminRateQuoteExportHTTPHandler(
				c.exporter,
				c.provider,
				AdminReadHTTPOptions{OperationTimeout: c.timeout},
			)
			if err == nil {
				t.Fatalf("want error for %s, got nil", c.name)
			}
		})
	}
}

// HTTP 端到端验证：仅持 merchant 范围 setting.read 时（真实服务 + 仓储替身）在产出第一行前
// 映射 403——全局报价台账绝不因 merchant 范围授予而被导出。
func TestAdminRateQuoteExportHTTPForbiddenWithoutPlatformScope(t *testing.T) {
	entries, ids := exportSampleRateQuoteBatch(3)
	repository := &rateQuoteExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminRateQuoteExportService(repository, 2, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: currencyMerchantScopedAuthorization(t),
		},
	}
	handler := newAdminRateQuoteExportTestHandler(t, service, principals)

	request := httptest.NewRequest(http.MethodGet, adminRateQuoteExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportRateQuotes(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status=%d want 403 body=%q", recorder.Code, recorder.Body.String())
	}
	if repository.calls != 0 {
		t.Fatalf("forbidden request reached repository: calls=%d", repository.calls)
	}
}

func TestAdminRateQuoteExportServiceStopsAtCap(t *testing.T) {
	entries, ids := exportSampleRateQuoteBatch(12)
	repository := &rateQuoteExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminRateQuoteExportService(repository, 4, 10)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	collected := make([]RateQuote, 0, 10)
	if err := service.Export(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		RateQuoteListFilter{},
		func(item RateQuote) error {
			collected = append(collected, item)
			return nil
		},
	); err != nil {
		t.Fatalf("export: %v", err)
	}
	if len(collected) != 10 {
		t.Fatalf("emitted=%d want 10 (hard cap)", len(collected))
	}
	if repository.calls != 3 {
		t.Fatalf("repository calls=%d want 3 (4+4+2)", repository.calls)
	}
	for index := range collected {
		if collected[index].QuoteNo != entries[index].QuoteNo {
			t.Fatalf("row %d out of keyset order: %q want %q", index, collected[index].QuoteNo, entries[index].QuoteNo)
		}
	}
}

func TestAdminRateQuoteExportServiceKeysetLoopAndExhaustion(t *testing.T) {
	entries, ids := exportSampleRateQuoteBatch(6)
	repository := &rateQuoteExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminRateQuoteExportService(repository, 4, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	collected := make([]RateQuote, 0, 6)
	if err := service.Export(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		RateQuoteListFilter{},
		func(item RateQuote) error {
			collected = append(collected, item)
			return nil
		},
	); err != nil {
		t.Fatalf("export: %v", err)
	}
	if len(collected) != 6 {
		t.Fatalf("emitted=%d want 6 (exhaustion)", len(collected))
	}
	if repository.calls != 2 {
		t.Fatalf("repository calls=%d want 2 (4+2)", repository.calls)
	}
	for index := range collected {
		if collected[index].QuoteNo != entries[index].QuoteNo {
			t.Fatalf("keyset order broken at row %d: %q want %q", index, collected[index].QuoteNo, entries[index].QuoteNo)
		}
	}
}

func TestAdminRateQuoteExportServiceNonAdvancingCursorAborts(t *testing.T) {
	repository := &rateQuoteExportNonAdvancingRepositoryFake{}
	service, err := newAdminRateQuoteExportService(repository, 2, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted := 0
	err = service.Export(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		RateQuoteListFilter{},
		func(RateQuote) error {
			emitted++
			return nil
		},
	)
	if err != ErrUnavailable {
		t.Fatalf("err=%v want ErrUnavailable (non-advancing keyset guard)", err)
	}
	// 守卫在第二批后触发（每批 2 行），故正好观察到 4 次 emit 后硬失败——绝不无界循环。
	if emitted != 4 {
		t.Fatalf("emitted=%d want 4 before abort", emitted)
	}
	if repository.calls != 2 {
		t.Fatalf("repository calls=%d want 2", repository.calls)
	}
}

func TestAdminRateQuoteExportServiceForbiddenWithoutPlatformScope(t *testing.T) {
	entries, ids := exportSampleRateQuoteBatch(3)
	repository := &rateQuoteExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminRateQuoteExportService(repository, 2, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted := 0
	err = service.Export(
		context.Background(),
		currencyMerchantScopedAuthorization(t),
		RateQuoteListFilter{},
		func(RateQuote) error {
			emitted++
			return nil
		},
	)
	if err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if emitted != 0 || repository.calls != 0 {
		t.Fatalf("forbidden export emitted=%d repo calls=%d, want 0/0", emitted, repository.calls)
	}
}

// 服务层对非法过滤器做纵深兜底：即便绕过 HTTP 校验，非法过滤器也在任何 emit 之前映射为
// ErrInvalidRequest（400），绝不下探仓储。
func TestAdminRateQuoteExportServiceRejectsInvalidFilter(t *testing.T) {
	entries, ids := exportSampleRateQuoteBatch(3)
	repository := &rateQuoteExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminRateQuoteExportService(repository, 2, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted := 0
	err = service.Export(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		RateQuoteListFilter{PricingCurrencyCode: "usd"},
		func(RateQuote) error {
			emitted++
			return nil
		},
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
	if emitted != 0 || repository.calls != 0 {
		t.Fatalf("invalid filter emitted=%d repo calls=%d, want 0/0", emitted, repository.calls)
	}
}

func TestAdminRateQuoteExportServiceRejectsInvalidConfig(t *testing.T) {
	entries, ids := exportSampleRateQuoteBatch(1)
	repository := &rateQuoteExportRepositoryFake{entries: entries, ids: ids}
	cases := []struct {
		name       string
		repository RateQuoteRepository
		batchSize  int
		maxRows    int
	}{
		{"nil repository", nil, exportBatchSize, maxExportRows},
		{"zero batch size", repository, 0, maxExportRows},
		{"batch size over max", repository, maxExportBatchSize + 1, maxExportRows},
		{"zero max rows", repository, exportBatchSize, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := newAdminRateQuoteExportService(c.repository, c.batchSize, c.maxRows); err != ErrInvalidServiceConfig {
				t.Fatalf("err=%v want ErrInvalidServiceConfig", err)
			}
		})
	}
	if _, err := NewAdminRateQuoteExportService(nil); err != ErrInvalidServiceConfig {
		t.Fatalf("NewAdminRateQuoteExportService(nil) err=%v want ErrInvalidServiceConfig", err)
	}
}

func TestRateQuoteCursorAdvanced(t *testing.T) {
	larger := rateQuoteCursor{present: true, id: exportTestRateQuoteID(5)}
	smaller := rateQuoteCursor{present: true, id: exportTestRateQuoteID(1)}

	// keyset 为内部 id DESC：前进 = 取到更小 id 的位置。
	if !rateQuoteCursorAdvanced(smaller, larger) {
		t.Fatal("smaller id must count as advanced (DESC keyset)")
	}
	if rateQuoteCursorAdvanced(larger, smaller) {
		t.Fatal("larger id must NOT count as advanced")
	}
	if rateQuoteCursorAdvanced(smaller, smaller) {
		t.Fatal("identical position must NOT count as advanced")
	}
}
