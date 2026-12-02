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

const adminAuditExportPath = "/api/admin/v1/audit-logs/export"

// adminAuditExporterFake 是流式导出处理器的边界替身：按序对每个配置项调用 emit，然后
// 返回配置的 err。三种模式合一：
//   - items 空 + err!=nil：产出第一行前失败（映射为 HTTP 错误码）；
//   - items 非空 + err==nil：正常流式；
//   - items 非空 + err!=nil：流式中途失败（处理器应中断连接）。
type adminAuditExporterFake struct {
	items     []AuditLog
	err       error
	calls     int
	gotAuth   *auth.Authorization
	gotFilter AuditListFilter
}

func (fake *adminAuditExporterFake) Export(
	_ context.Context,
	authorization *auth.Authorization,
	filter AuditListFilter,
	emit func(AuditLog) error,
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

// auditExportRepositoryFake 在内存数据集上模拟 listAuditLogsSQL 的 keyset 分批语义
// （(created_at, id) DESC、游标严格取更旧的行），每行配一个 encodeAuditCursor 生成的
// 不透明令牌——用于在真实 AdminAuditExportService 上验证分批循环、硬上界与游标前进。
type auditExportRepositoryFake struct {
	entries  []AuditLog
	ids      []string
	err      error
	calls    int
	gotScope AuthorizationScope
}

func (fake *auditExportRepositoryFake) ListAuditLogs(
	_ context.Context,
	scope AuthorizationScope,
	cursor auditCursor,
	fetchLimit int,
	_ AuditListFilter,
) ([]auditLogRow, error) {
	fake.calls++
	fake.gotScope = scope
	if fake.err != nil {
		return nil, fake.err
	}
	start := 0
	if cursor.present {
		start = len(fake.entries)
		for index := range fake.entries {
			position := auditCursor{
				present:   true,
				createdAt: fake.entries[index].CreatedAt,
				id:        fake.ids[index],
			}
			if auditCursorAdvanced(position, cursor) {
				start = index
				break
			}
		}
	}
	rows := make([]auditLogRow, 0, fetchLimit)
	for index := start; index < len(fake.entries) && len(rows) < fetchLimit; index++ {
		rows = append(rows, auditLogRow{
			entry:  fake.entries[index],
			cursor: encodeAuditCursor(fake.entries[index].CreatedAt, fake.ids[index]),
		})
	}
	return rows, nil
}

// auditExportNonAdvancingRepositoryFake 无论收到什么游标都返回一个"满批"、且最后一行
// keyset 位置固定不变的批次——模拟异常仓储 keyset 不前进，用于验证服务层的严格前进
// 守卫会硬失败兜底而非无界循环 / 重复输出。
type auditExportNonAdvancingRepositoryFake struct {
	calls int
}

func (fake *auditExportNonAdvancingRepositoryFake) ListAuditLogs(
	_ context.Context,
	_ AuthorizationScope,
	_ auditCursor,
	fetchLimit int,
	_ AuditListFilter,
) ([]auditLogRow, error) {
	fake.calls++
	entry := adminAuditReadSampleEntry()
	fixedID := exportTestAuditID(0)
	rows := make([]auditLogRow, fetchLimit)
	for index := range rows {
		rows[index] = auditLogRow{
			entry:  entry,
			cursor: encodeAuditCursor(entry.CreatedAt, fixedID),
		}
	}
	return rows, nil
}

// exportTestAuditID 把序号编码为合法且按字典序稳定的规范小写 UUID：固定 8-4-4-4 前缀
// （保留 uuid v7 版本位 '7' 与 RFC4122 变体位 '8'），仅末段随序号变化——12 位十进制
// 定宽左填 '0'（十进制数字均为合法十六进制）。用于给样本审计行赋唯一稳定 id。
func exportTestAuditID(sequence int) string {
	return fmt.Sprintf("018f5a3c-1b2d-7e4f-8a90-%012d", sequence)
}

// exportSampleAuditBatch 生成 n 条按 created_at 严格降序（逐条 -1s、微秒精度彼此相异）、
// id 唯一的样本审计日志，entry 与 id 并列返回。created_at 单键即可稳定 keyset 排序。
func exportSampleAuditBatch(n int) ([]AuditLog, []string) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	entries := make([]AuditLog, n)
	ids := make([]string, n)
	for index := 0; index < n; index++ {
		entry := adminAuditReadSampleEntry()
		entry.CreatedAt = base.Add(-time.Duration(index) * time.Second)
		entries[index] = entry
		ids[index] = exportTestAuditID(index)
	}
	return entries, ids
}

func newAdminAuditExportTestHandler(
	t *testing.T,
	exporter AdminAuditExporter,
	principals auth.AdminRequestPrincipalProvider,
) *AdminAuditExportHTTPHandler {
	t.Helper()
	handler, err := NewAdminAuditExportHTTPHandler(
		exporter,
		principals,
		AdminReadHTTPOptions{OperationTimeout: time.Second},
	)
	if err != nil {
		t.Fatalf("construct audit export handler: %v", err)
	}
	return handler
}

// assertAuditExportNDJSONHasNoLeak 校验导出的每行 NDJSON 绝不含任何内部标识或内部列。
// AuditLog 类型本身即白名单（结构体根本不含这些字段），此断言防未来结构漂移。
func assertAuditExportNDJSONHasNoLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "user_id", "merchant_id", "store_id", "resource_id",
		"mfa_step_up_id", "admin_step_up_grant_id", "old_data", "new_data",
		"ip_address", "user_agent", "request_id", "prev_hash", "entry_hash",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("export leaked %q: %s", leak, body)
		}
	}
}

// 授予平台范围的 invoice.read（刻意不含 audit.read），用于验证缺少 audit.read 授权时
// 服务层在任何 emit 之前返回 ErrForbidden。
func adminAuditExportNoGrantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	authorization, err := auth.NewAuthorization(
		[]string{permissionInvoiceRead},
		[]auth.PermissionGrant{{
			Permission: permissionInvoiceRead,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

func TestAdminAuditExportHTTPStreamsNDJSON(t *testing.T) {
	authorization := adminAuditReadTestAuthorization(t)
	first := adminAuditReadSampleEntry()
	first.Action = "api_key.created"
	second := adminAuditReadSampleEntry()
	second.Action = "merchant.activated"
	third := adminAuditReadSampleEntry()
	third.Action = "invoice.cancelled"
	exporter := &adminAuditExporterFake{items: []AuditLog{first, second, third}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminAuditExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminAuditExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportAuditLogs(recorder, request)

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
	assertAuditExportNDJSONHasNoLeak(t, body)
	lines := splitNDJSONLines(body)
	if len(lines) != 3 {
		t.Fatalf("want 3 NDJSON lines, got %d: %q", len(lines), body)
	}
	wantActions := []string{"api_key.created", "merchant.activated", "invoice.cancelled"}
	for index, line := range lines {
		var entry struct {
			Action       string `json:"action"`
			ResourceType string `json:"resource_type"`
			ActorType    string `json:"actor_type"`
			Reason       string `json:"reason"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d not valid JSON: %v (%q)", index, err, line)
		}
		if entry.Action != wantActions[index] ||
			entry.ResourceType != "API_KEY" ||
			entry.ActorType != "USER" ||
			entry.Reason != "rotated per key policy" {
			t.Fatalf("line %d unexpected: %#v", index, entry)
		}
	}
}

func TestAdminAuditExportHTTPServiceErrorMapping(t *testing.T) {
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
			exporter := &adminAuditExporterFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: adminAuditReadTestAuthorization(t),
				},
			}
			handler := newAdminAuditExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(http.MethodGet, adminAuditExportPath, nil)
			recorder := httptest.NewRecorder()
			handler.ExportAuditLogs(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if exporter.calls != 1 {
				t.Fatalf("exporter calls=%d want 1", exporter.calls)
			}
		})
	}
}

func TestAdminAuditExportHTTPDependencyUnavailable(t *testing.T) {
	exporter := &adminAuditExporterFake{}
	principals := &adminReadPrincipalProviderFake{err: ErrUnavailable}
	handler := newAdminAuditExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminAuditExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportAuditLogs(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want 503 body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 0 {
		t.Fatalf("exporter unexpectedly invoked: calls=%d", exporter.calls)
	}
}

func TestAdminAuditExportHTTPRejectsBadTransport(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		want   int
	}{
		{"wrong method", http.MethodPost, adminAuditExportPath, http.StatusMethodNotAllowed},
		{"pagination param rejected on export", http.MethodGet, adminAuditExportPath + "?limit=10", http.StatusBadRequest},
		{"unknown query param rejected", http.MethodGet, adminAuditExportPath + "?foo=bar", http.StatusBadRequest},
		{"cursor param rejected on export", http.MethodGet, adminAuditExportPath + "?cursor=abc", http.StatusBadRequest},
		{"repeated filter param rejected", http.MethodGet, adminAuditExportPath + "?action=a&action=b", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exporter := &adminAuditExporterFake{}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: adminAuditReadTestAuthorization(t),
				},
			}
			handler := newAdminAuditExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(c.method, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.ExportAuditLogs(recorder, request)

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

// 导出端点须把合法过滤参数解析后原样透传给导出器（与列表端点同款五维过滤），导出器据此
// 在 audit.read 范围内收窄归档子集。此处以导出器替身捕获透传的 filter，断言解析口径。
func TestAdminAuditExportHTTPForwardsFilters(t *testing.T) {
	exporter := &adminAuditExporterFake{items: []AuditLog{adminAuditReadSampleEntry()}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: adminAuditReadTestAuthorization(t)},
	}
	handler := newAdminAuditExportTestHandler(t, exporter, principals)

	target := adminAuditExportPath +
		"?action=api_key.created" +
		"&resource_type=API_KEY" +
		"&actor_type=USER" +
		"&created_from=2026-01-01T00:00:00Z" +
		"&created_to=2026-02-01T00:00:00Z"
	request := httptest.NewRequest(http.MethodGet, target, nil)
	recorder := httptest.NewRecorder()
	handler.ExportAuditLogs(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 1 {
		t.Fatalf("exporter calls=%d want 1", exporter.calls)
	}
	got := exporter.gotFilter
	if got.Action != "api_key.created" ||
		got.ResourceType != "API_KEY" ||
		got.ActorType != "USER" {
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
}

// 无任何查询参数时导出器须收到零值过滤器（导出全量，行为与引入过滤前逐字一致）。
func TestAdminAuditExportHTTPForwardsZeroFilterByDefault(t *testing.T) {
	exporter := &adminAuditExporterFake{items: []AuditLog{adminAuditReadSampleEntry()}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: adminAuditReadTestAuthorization(t)},
	}
	handler := newAdminAuditExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminAuditExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportAuditLogs(recorder, request)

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
func TestAdminAuditExportHTTPRejectsInvalidFilters(t *testing.T) {
	cases := []struct {
		name   string
		target string
	}{
		{"blank action", adminAuditExportPath + "?action="},
		{"action too long", adminAuditExportPath + "?action=" + strings.Repeat("a", 97)},
		{"action leading space", adminAuditExportPath + "?action=%20x"},
		{"blank resource_type", adminAuditExportPath + "?resource_type="},
		{"resource_type too long", adminAuditExportPath + "?resource_type=" + strings.Repeat("r", 65)},
		{"bad actor_type", adminAuditExportPath + "?actor_type=ROBOT"},
		{"lowercase actor_type", adminAuditExportPath + "?actor_type=user"},
		{"malformed created_from", adminAuditExportPath + "?created_from=2026-01-01"},
		{"reversed interval", adminAuditExportPath + "?created_from=2026-02-01T00:00:00Z&created_to=2026-01-01T00:00:00Z"},
		{"equal interval", adminAuditExportPath + "?created_from=2026-01-01T00:00:00Z&created_to=2026-01-01T00:00:00Z"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exporter := &adminAuditExporterFake{}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{Authorization: adminAuditReadTestAuthorization(t)},
			}
			handler := newAdminAuditExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(http.MethodGet, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.ExportAuditLogs(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if exporter.calls != 0 || principals.calls != 0 {
				t.Fatalf("invalid filter reached service: exporter=%d principals=%d", exporter.calls, principals.calls)
			}
		})
	}
}

func TestAdminAuditExportHTTPMidStreamErrorAborts(t *testing.T) {
	entry := adminAuditReadSampleEntry()
	exporter := &adminAuditExporterFake{
		items: []AuditLog{entry},
		err:   ErrUnavailable, // 首行已发出后才失败
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminAuditReadTestAuthorization(t),
		},
	}
	handler := newAdminAuditExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminAuditExportPath, nil)
	recorder := httptest.NewRecorder()

	defer func() {
		if got := recover(); got != http.ErrAbortHandler {
			t.Fatalf("want panic http.ErrAbortHandler, got %v", got)
		}
	}()
	handler.ExportAuditLogs(recorder, request)
	t.Fatal("handler returned without panicking on mid-stream error")
}

func TestAdminAuditExportHTTPZeroRowsIsEmpty200(t *testing.T) {
	exporter := &adminAuditExporterFake{} // 零行、无错误
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminAuditReadTestAuthorization(t),
		},
	}
	handler := newAdminAuditExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminAuditExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportAuditLogs(recorder, request)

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

func TestAdminAuditExportHTTPRejectsInvalidConfig(t *testing.T) {
	principals := &adminReadPrincipalProviderFake{}
	exporter := &adminAuditExporterFake{}
	cases := []struct {
		name     string
		exporter AdminAuditExporter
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
			_, err := NewAdminAuditExportHTTPHandler(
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

// HTTP 端到端验证：缺少 audit.read 授权时（真实服务 + 仓储替身）在产出第一行前映射 403。
func TestAdminAuditExportHTTPForbiddenWithoutGrant(t *testing.T) {
	entries, ids := exportSampleAuditBatch(3)
	repository := &auditExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminAuditExportService(repository, 2, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminAuditExportNoGrantAuthorization(t),
		},
	}
	handler := newAdminAuditExportTestHandler(t, service, principals)

	request := httptest.NewRequest(http.MethodGet, adminAuditExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportAuditLogs(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status=%d want 403 body=%q", recorder.Code, recorder.Body.String())
	}
	if repository.calls != 0 {
		t.Fatalf("forbidden request reached repository: calls=%d", repository.calls)
	}
}

func TestAdminAuditExportServiceStopsAtCap(t *testing.T) {
	entries, ids := exportSampleAuditBatch(12)
	repository := &auditExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminAuditExportService(repository, 4, 10)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	collected := make([]AuditLog, 0, 10)
	if err := service.Export(
		context.Background(),
		adminAuditReadTestAuthorization(t),
		AuditListFilter{},
		func(item AuditLog) error {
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
		if !collected[index].CreatedAt.Equal(entries[index].CreatedAt) {
			t.Fatalf("row %d out of keyset order: %v", index, collected[index].CreatedAt)
		}
	}
}

func TestAdminAuditExportServiceKeysetLoopAndExhaustion(t *testing.T) {
	entries, ids := exportSampleAuditBatch(6)
	repository := &auditExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminAuditExportService(repository, 4, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	collected := make([]AuditLog, 0, 6)
	if err := service.Export(
		context.Background(),
		adminAuditReadTestAuthorization(t),
		AuditListFilter{},
		func(item AuditLog) error {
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
	for index := 1; index < len(collected); index++ {
		if !collected[index].CreatedAt.Before(collected[index-1].CreatedAt) {
			t.Fatalf("keyset not strictly advancing at row %d", index)
		}
	}
}

func TestAdminAuditExportServiceNonAdvancingCursorAborts(t *testing.T) {
	repository := &auditExportNonAdvancingRepositoryFake{}
	service, err := newAdminAuditExportService(repository, 2, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted := 0
	err = service.Export(
		context.Background(),
		adminAuditReadTestAuthorization(t),
		AuditListFilter{},
		func(AuditLog) error {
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

func TestAdminAuditExportServiceForbiddenWithoutGrant(t *testing.T) {
	entries, ids := exportSampleAuditBatch(3)
	repository := &auditExportRepositoryFake{entries: entries, ids: ids}
	service, err := newAdminAuditExportService(repository, 2, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted := 0
	err = service.Export(
		context.Background(),
		adminAuditExportNoGrantAuthorization(t),
		AuditListFilter{},
		func(AuditLog) error {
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

func TestAdminAuditExportServiceRejectsInvalidConfig(t *testing.T) {
	entries, ids := exportSampleAuditBatch(1)
	repository := &auditExportRepositoryFake{entries: entries, ids: ids}
	cases := []struct {
		name       string
		repository AuditRepository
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
			if _, err := newAdminAuditExportService(c.repository, c.batchSize, c.maxRows); err != ErrInvalidServiceConfig {
				t.Fatalf("err=%v want ErrInvalidServiceConfig", err)
			}
		})
	}
	if _, err := NewAdminAuditExportService(nil); err != ErrInvalidServiceConfig {
		t.Fatalf("NewAdminAuditExportService(nil) err=%v want ErrInvalidServiceConfig", err)
	}
}

func TestAuditCursorAdvanced(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	older := auditCursor{present: true, createdAt: base.Add(-time.Second), id: exportTestAuditID(5)}
	newer := auditCursor{present: true, createdAt: base, id: exportTestAuditID(1)}
	sameTimeLowID := auditCursor{present: true, createdAt: base, id: exportTestAuditID(1)}
	sameTimeHighID := auditCursor{present: true, createdAt: base, id: exportTestAuditID(2)}

	if !auditCursorAdvanced(older, newer) {
		t.Fatal("older created_at must count as advanced (DESC keyset)")
	}
	if auditCursorAdvanced(newer, older) {
		t.Fatal("newer created_at must NOT count as advanced")
	}
	if !auditCursorAdvanced(sameTimeLowID, sameTimeHighID) {
		t.Fatal("equal created_at with smaller id must count as advanced")
	}
	if auditCursorAdvanced(sameTimeHighID, sameTimeLowID) {
		t.Fatal("equal created_at with larger id must NOT count as advanced")
	}
	if auditCursorAdvanced(sameTimeLowID, sameTimeLowID) {
		t.Fatal("identical position must NOT count as advanced")
	}
}
