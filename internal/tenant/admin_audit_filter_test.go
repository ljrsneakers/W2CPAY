package tenant

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// TestAuditListFilterZeroAndValidation 覆盖 AuditListFilter 的零值语义与防御性后置
// 校验：零值不过滤；合法各维度通过；越界 / 非枚举 / 逆序时间区间一律判非法。
func TestAuditListFilterZeroAndValidation(t *testing.T) {
	t.Parallel()

	if !(AuditListFilter{}).IsZero() {
		t.Fatalf("zero-value filter must report IsZero")
	}
	if (AuditListFilter{Action: "x"}).IsZero() {
		t.Fatalf("non-zero filter must not report IsZero")
	}
	if !validAuditListFilter(AuditListFilter{}) {
		t.Fatalf("zero-value filter must be valid")
	}

	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	valid := AuditListFilter{
		Action:       "api_key.created",
		ResourceType: "API_KEY",
		ActorType:    "USER",
		CreatedFrom:  &from,
		CreatedTo:    &to,
	}
	if !validAuditListFilter(valid) {
		t.Fatalf("fully-populated valid filter rejected")
	}
	if valid.IsZero() {
		t.Fatalf("populated filter reported IsZero")
	}

	reversed := to
	before := from
	cases := map[string]AuditListFilter{
		"action too long":     {Action: strings.Repeat("a", 97)},
		"action blank":        {Action: " "},
		"resource too long":   {ResourceType: strings.Repeat("r", 65)},
		"actor not enum":      {ActorType: "ROBOT"},
		"actor lowercase":     {ActorType: "user"},
		"reversed interval":   {CreatedFrom: &reversed, CreatedTo: &before},
		"equal interval ends": {CreatedFrom: &from, CreatedTo: &from},
	}
	for name, filter := range cases {
		filter := filter
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if validAuditListFilter(filter) {
				t.Fatalf("invalid filter accepted: %#v", filter)
			}
		})
	}
}

// TestAdminAuditReadHTTPListForwardsFilters 验证列表端点把 URL 查询里的过滤条件精确
// 解析并原样转发给服务层——过滤参数确实作为服务端过滤生效，而非被静默忽略。
func TestAdminAuditReadHTTPListForwardsFilters(t *testing.T) {
	entry := adminAuditReadSampleEntry()
	reader := &adminAuditReaderFake{page: Page[AuditLog]{Items: []AuditLog{entry}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{
		Authorization: adminAuditReadTestAuthorization(t),
	}}
	handler := newAdminAuditReadTestHandler(t, reader, principals)

	target := "/api/admin/v1/audit-logs?limit=10" +
		"&action=api_key.created" +
		"&resource_type=API_KEY" +
		"&actor_type=USER" +
		"&created_from=2026-01-01T00:00:00Z" +
		"&created_to=2026-02-01T00:00:00Z"
	request := httptest.NewRequest(http.MethodGet, target, nil)
	recorder := httptest.NewRecorder()
	handler.ListAuditLogs(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls=%d want 1", reader.calls)
	}
	got := reader.gotFilter
	if got.Action != "api_key.created" ||
		got.ResourceType != "API_KEY" ||
		got.ActorType != "USER" {
		t.Fatalf("filter text fields not forwarded: %#v", got)
	}
	wantFrom := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if got.CreatedFrom == nil || !got.CreatedFrom.Equal(wantFrom) ||
		got.CreatedTo == nil || !got.CreatedTo.Equal(wantTo) {
		t.Fatalf("filter time window not forwarded: %#v", got)
	}
	if reader.gotListOpts.Limit != 10 {
		t.Fatalf("limit not forwarded: %d", reader.gotListOpts.Limit)
	}
}

// TestAdminAuditReadHTTPListForwardsZeroFilterByDefault 验证不带任何过滤参数时，服务层
// 收到零值过滤器（行为与引入过滤前完全一致）。
func TestAdminAuditReadHTTPListForwardsZeroFilterByDefault(t *testing.T) {
	reader := &adminAuditReaderFake{page: Page[AuditLog]{}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{
		Authorization: adminAuditReadTestAuthorization(t),
	}}
	handler := newAdminAuditReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/audit-logs?limit=5", nil)
	recorder := httptest.NewRecorder()
	handler.ListAuditLogs(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || !reader.gotFilter.IsZero() {
		t.Fatalf("default request must forward zero filter: calls=%d filter=%#v", reader.calls, reader.gotFilter)
	}
}

// TestAdminAuditReadHTTPListRejectsInvalidFilters 验证非法过滤参数在传输层即被拒为 400，
// 且绝不触达主体解析或服务层（reader / principals 零调用）——过滤参数不会被静默降级为
// “不过滤 + 全量返回”。
func TestAdminAuditReadHTTPListRejectsInvalidFilters(t *testing.T) {
	cases := []struct {
		name   string
		target string
	}{
		{"actor not enum", "/api/admin/v1/audit-logs?actor_type=ROBOT"},
		{"actor lowercase", "/api/admin/v1/audit-logs?actor_type=user"},
		{"action blank", "/api/admin/v1/audit-logs?action="},
		{"action with trailing space", "/api/admin/v1/audit-logs?action=abc%20"},
		{"resource blank", "/api/admin/v1/audit-logs?resource_type="},
		{"created_from not rfc3339", "/api/admin/v1/audit-logs?created_from=2026-01-01"},
		{"created_to not rfc3339", "/api/admin/v1/audit-logs?created_to=yesterday"},
		{
			name:   "reversed interval",
			target: "/api/admin/v1/audit-logs?created_from=2026-02-01T00:00:00Z&created_to=2026-01-01T00:00:00Z",
		},
		{
			name:   "equal interval ends",
			target: "/api/admin/v1/audit-logs?created_from=2026-02-01T00:00:00Z&created_to=2026-02-01T00:00:00Z",
		},
		{"duplicate action", "/api/admin/v1/audit-logs?action=a&action=b"},
		{"unknown filter param", "/api/admin/v1/audit-logs?resource=API_KEY"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			reader := &adminAuditReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{
				Authorization: adminAuditReadTestAuthorization(t),
			}}
			handler := newAdminAuditReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.ListAuditLogs(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("invalid filter reached downstream: reader=%d principal=%d", reader.calls, principals.calls)
			}
		})
	}
}

// auditFilterEmptyRows 是一个立即耗尽的 postgresRows 假实现，用于在不构造真实连接池的
// 前提下驱动 ListAuditLogs 走完查询路径，从而观测下推给 Query 的参数。
type auditFilterEmptyRows struct{}

func (auditFilterEmptyRows) Next() bool        { return false }
func (auditFilterEmptyRows) Scan(...any) error { return nil }
func (auditFilterEmptyRows) Err() error        { return nil }
func (auditFilterEmptyRows) Close()            {}

// TestPostgresListAuditLogsBindsFilterArgs 验证仓储把过滤条件按约定的占位符位置
// （$7..$11）下推给 SQL，且 LIMIT 仍绑 $6、ORDER BY / keyset 不变——即过滤只作为附加
// 谓词，绝不改变分页语义。同时断言 SQL 文本含全部五个过滤谓词。
func TestPostgresListAuditLogsBindsFilterArgs(t *testing.T) {
	t.Parallel()

	// SQL 文本必含五个过滤谓词与不变的 keyset / LIMIT 绑定。
	normalized := strings.Join(strings.Fields(listAuditLogsSQL), " ")
	for _, fragment := range []string{
		"($7::text = '' OR audit_log.action = $7::text)",
		"($8::text = '' OR audit_log.resource_type = $8::text)",
		"(audit_log.user_id IS NOT NULL) = ($9::text = 'USER')",
		"($10::timestamptz IS NULL OR audit_log.created_at >= $10::timestamptz)",
		"($11::timestamptz IS NULL OR audit_log.created_at < $11::timestamptz)",
		"ORDER BY audit_log.created_at DESC, audit_log.id DESC LIMIT $6",
	} {
		if !strings.Contains(normalized, fragment) {
			t.Fatalf("listAuditLogsSQL missing %q:\n%s", fragment, normalized)
		}
	}

	scope, err := permissionScope(adminAuditReadTestAuthorization(t), permissionAuditRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	filter := AuditListFilter{
		Action:       "api_key.created",
		ResourceType: "API_KEY",
		ActorType:    "SYSTEM",
		CreatedFrom:  &from,
		CreatedTo:    &to,
	}

	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = args
			return auditFilterEmptyRows{}, nil
		},
	}
	repository, err := newPostgresAuditRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	rows, err := repository.ListAuditLogs(context.Background(), scope, auditCursor{}, 10, filter)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if len(gotArgs) != 11 {
		t.Fatalf("arg count=%d want 11: %#v", len(gotArgs), gotArgs)
	}
	// $6（args[5]）= fetchLimit，keyset 分页参数不变；$7..$11（args[6..10]）= 过滤参数。
	if gotArgs[5] != 10 {
		t.Fatalf("fetchLimit arg=%v want 10", gotArgs[5])
	}
	if gotArgs[6] != "api_key.created" {
		t.Fatalf("action arg=%v", gotArgs[6])
	}
	if gotArgs[7] != "API_KEY" {
		t.Fatalf("resource_type arg=%v", gotArgs[7])
	}
	if gotArgs[8] != "SYSTEM" {
		t.Fatalf("actor_type arg=%v", gotArgs[8])
	}
	gotFrom, ok := gotArgs[9].(*time.Time)
	if !ok || gotFrom == nil || !gotFrom.Equal(from) {
		t.Fatalf("created_from arg=%v", gotArgs[9])
	}
	gotTo, ok := gotArgs[10].(*time.Time)
	if !ok || gotTo == nil || !gotTo.Equal(to) {
		t.Fatalf("created_to arg=%v", gotArgs[10])
	}
}

// TestPostgresListAuditLogsRejectsInvalidFilter 验证仓储层对非法过滤器做纵深兜底：
// 即便绕过 HTTP 校验，非法过滤器也会被 validateRepositoryCommand 判为 ErrInvalidRequest，
// 绝不发起查询。
func TestPostgresListAuditLogsRejectsInvalidFilter(t *testing.T) {
	t.Parallel()

	scope, err := permissionScope(adminAuditReadTestAuthorization(t), permissionAuditRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	stub := &postgresQueryerStub{
		query: func(context.Context, string, ...any) (postgresRows, error) {
			t.Fatalf("query must not run for invalid filter")
			return nil, nil
		},
	}
	repository, err := newPostgresAuditRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	_, err = repository.ListAuditLogs(
		context.Background(),
		scope,
		auditCursor{},
		10,
		AuditListFilter{ActorType: "ROBOT"},
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
}
