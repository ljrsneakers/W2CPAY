package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// adminWebhookDeliveryTestUUID 是一个既通过 auth.isCanonicalRFCUUID(version 7 /
// variant 0x80)又通过 validCanonicalUUID(小写 hex + dash 定位)的规范 RFC UUID,
// 用于合成 merchant 范围授权与游标 id。
const adminWebhookDeliveryTestUUID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminWebhookDeliveryReaderFake struct {
	page        Page[WebhookDelivery]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminWebhookDeliveryReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[WebhookDelivery], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// webhookDeliveryRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type webhookDeliveryRepositoryFake struct {
	rows      []webhookDeliveryRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor webhookDeliveryCursor
	gotLimit  int
}

func (f *webhookDeliveryRepositoryFake) ListWebhookDeliveries(
	_ context.Context,
	scope AuthorizationScope,
	cursor webhookDeliveryCursor,
	fetchLimit int,
) ([]webhookDeliveryRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminWebhookDeliveryReadTestHandler(t *testing.T, reader AdminWebhookDeliveryReader, principals auth.AdminRequestPrincipalProvider) *AdminWebhookDeliveryReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminWebhookDeliveryReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct webhook delivery read handler: %v", err)
	}
	return handler
}

// adminWebhookDeliveryPlatformAuthorization 授予平台范围的 setting.read。
func adminWebhookDeliveryPlatformAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct platform authorization: %v", err)
	}
	return authorization
}

// adminWebhookDeliveryMerchantAuthorization 授予 merchant 范围的 setting.read——
// webhook 投递是全局平台取证数据,服务层对 merchant-only 授予须 fail-closed 为 403。
func adminWebhookDeliveryMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminWebhookDeliveryTestUUID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

// adminWebhookDeliveryReadSample 返回一条 DELIVERED、终态一致的规范样例(所有公共业务标识
// 刻意非 UUID 形态,以满足 bare-uuid 泄漏断言)。
func adminWebhookDeliveryReadSample() WebhookDelivery {
	deliveredAt := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	httpStatus := 200
	return WebhookDelivery{
		DeliveryNo:            "whd_0000000000000000000000000000a1b2",
		EventNo:               "evt_0000000000000000000000000000c3d4",
		InvoiceNo:             "INV-20260102-0001",
		EventType:             "invoice.paid",
		InvoiceVersion:        3,
		EndpointConfigVersion: 1,
		CallbackURL:           "https://merchant.example.com/webhooks/w2c",
		Status:                "DELIVERED",
		AttemptCount:          2,
		LastHTTPStatus:        &httpStatus,
		LastErrorCode:         nil,
		NextAttemptAt:         time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
		DeliveredAt:           &deliveredAt,
		CreatedAt:             time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:             time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(deliveries.id / webhook_event_id /
// endpoint_id / invoice_id / merchant_id / store_id / source_outbox_event_id)、租约/锁
// 明细(lease_owner / lease_generation / locked_until)、密钥版本 secret_version、原始签名
// 载荷(payload_json / payload_bytes)或 per-attempt 网络/正文列(resolved_ip / remote_ip /
// response_body_digest / response_body_truncated)。
func assertWebhookDeliveryResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "webhook_event_id", "endpoint_id", "invoice_id",
		"merchant_id", "store_id", "source_outbox_event_id",
		"lease_owner", "lease_generation", "locked_until",
		"secret_version", "payload_json", "payload_bytes",
		"resolved_ip", "remote_ip", "response_body_digest",
		"response_body_truncated",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminWebhookDeliveryReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminWebhookDeliveryPlatformAuthorization(t)
	nextCursor := encodeWebhookDeliveryCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminWebhookDeliveryReaderFake{page: Page[WebhookDelivery]{
		Items:      []WebhookDelivery{adminWebhookDeliveryReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWebhookDeliveryReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-deliveries?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListWebhookDeliveries(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertWebhookDeliveryResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				DeliveryNo            string `json:"delivery_no"`
				EventNo               string `json:"event_no"`
				InvoiceNo             string `json:"invoice_no"`
				EventType             string `json:"event_type"`
				InvoiceVersion        int64  `json:"invoice_version"`
				EndpointConfigVersion int64  `json:"endpoint_config_version"`
				CallbackURL           string `json:"callback_url"`
				Status                string `json:"status"`
				AttemptCount          int    `json:"attempt_count"`
				LastHTTPStatus        *int   `json:"last_http_status"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
	item := envelope.Data.Items[0]
	if item.DeliveryNo != "whd_0000000000000000000000000000a1b2" ||
		item.EventNo != "evt_0000000000000000000000000000c3d4" ||
		item.InvoiceNo != "INV-20260102-0001" ||
		item.EventType != "invoice.paid" ||
		item.InvoiceVersion != 3 || item.EndpointConfigVersion != 1 ||
		item.CallbackURL != "https://merchant.example.com/webhooks/w2c" ||
		item.Status != "DELIVERED" || item.AttemptCount != 2 ||
		item.LastHTTPStatus == nil || *item.LastHTTPStatus != 200 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminWebhookDeliveryReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminWebhookDeliveryReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookDeliveryPlatformAuthorization(t)}}
			handler := newAdminWebhookDeliveryReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-deliveries", nil)
			recorder := httptest.NewRecorder()
			handler.ListWebhookDeliveries(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输非法时必须先于主体解析和服务层被拒绝(无路径参数,仅方法一维)。
func TestAdminWebhookDeliveryReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminWebhookDeliveryReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookDeliveryPlatformAuthorization(t)}}
	handler := newAdminWebhookDeliveryReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/webhook-deliveries", nil)
	recorder := httptest.NewRecorder()
	handler.ListWebhookDeliveries(recorder, request)

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusMethodNotAllowed, recorder.Body.String())
	}
	if recorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("Allow=%q want GET", recorder.Header().Get("Allow"))
	}
	if reader.calls != 0 || principals.calls != 0 {
		t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
	}
}

// 未知查询参数与非法游标须在服务层之前被拒为 400(webhook 投递台账只接受 limit / cursor)。
func TestAdminWebhookDeliveryReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"invoice_no=INV-1",
		"status=DELIVERED",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminWebhookDeliveryReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookDeliveryPlatformAuthorization(t)}}
			handler := newAdminWebhookDeliveryReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-deliveries?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListWebhookDeliveries(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 服务层从平台范围鉴权快照派生 PlatformAllowed 范围,把 limit+1 透传给仓储;
// 范围绝不来自查询参数。
func TestAdminWebhookDeliveryServiceListPlatformScope(t *testing.T) {
	repository := &webhookDeliveryRepositoryFake{
		rows: []webhookDeliveryRow{{
			entry:  adminWebhookDeliveryReadSample(),
			cursor: encodeWebhookDeliveryCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminWebhookDeliveryService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminWebhookDeliveryPlatformAuthorization(t),
		ListOptions{Limit: 25},
	)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.calls != 1 {
		t.Fatalf("repository calls=%d want 1", repository.calls)
	}
	if !repository.gotScope.PlatformAllowed {
		t.Fatalf("platform scope not derived: %#v", repository.gotScope)
	}
	if repository.gotLimit != 26 {
		t.Fatalf("fetch limit=%d want limit+1=26", repository.gotLimit)
	}
	if len(page.Items) != 1 {
		t.Fatalf("page items=%d want 1", len(page.Items))
	}
}

// 仅持 merchant 范围 setting.read 时,webhook 投递是全局平台取证数据,服务层须 fail-closed
// 为 403,绝不查询仓储(与 store.read merchant-scoped 端点相反)。
func TestAdminWebhookDeliveryServiceListForbidsMerchantScope(t *testing.T) {
	repository := &webhookDeliveryRepositoryFake{}
	service, err := NewAdminWebhookDeliveryService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminWebhookDeliveryMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminWebhookDeliveryServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &webhookDeliveryRepositoryFake{}
	service, err := NewAdminWebhookDeliveryService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	authorization, err := auth.NewAuthorization(nil, nil)
	if err != nil {
		t.Fatalf("construct empty authorization: %v", err)
	}
	if _, err := service.List(context.Background(), authorization, ListOptions{}); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on forbidden: calls=%d", repository.calls)
	}
}

// webhookDeliveryEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储实际传给
// Query 的 SQL 与参数,无需构造真实结果集。
type webhookDeliveryEmptyRows struct{}

func (webhookDeliveryEmptyRows) Next() bool          { return false }
func (webhookDeliveryEmptyRows) Scan(_ ...any) error { return nil }
func (webhookDeliveryEmptyRows) Err() error          { return nil }
func (webhookDeliveryEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样传给 definer
// 函数调用:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminWebhookDeliveryRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return webhookDeliveryEmptyRows{}, nil
		},
	}
	repository, err := newPostgresWebhookDeliveryRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListWebhookDeliveries(context.Background(), scope, webhookDeliveryCursor{}, 10)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listWebhookDeliveriesSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != webhookDeliveryCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样传给 definer 函数调用。
func TestAdminWebhookDeliveryRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return webhookDeliveryEmptyRows{}, nil
		},
	}
	repository, err := newPostgresWebhookDeliveryRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := webhookDeliveryCursor{present: true, id: adminWebhookDeliveryTestUUID}
	if _, err := repository.ListWebhookDeliveries(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminWebhookDeliveryTestUUID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// SQL 必经 SECURITY DEFINER 函数读取,绝不直读原始表、绝不 SELECT 通配符或原始载荷 / 密钥。
func TestAdminWebhookDeliveryReadSQLCallsDefinerNoRawTable(t *testing.T) {
	normalized := strings.Join(strings.Fields(listWebhookDeliveriesSQL), " ")
	if !strings.Contains(
		normalized,
		"webhook.admin_list_webhook_deliveries_v1($1::boolean, $2::uuid, $3::integer)",
	) {
		t.Fatalf("SQL does not call the definer reader function:\n%s", listWebhookDeliveriesSQL)
	}
	if !strings.Contains(normalized, "SELECT item, cursor_id") {
		t.Fatalf("SQL missing curated (item, cursor_id) projection:\n%s", listWebhookDeliveriesSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"FROM webhook.deliveries",
		"payload_json",
		"payload_bytes",
		"secret_version",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (definer boundary bypass / secret leak):\n%s", forbidden, listWebhookDeliveriesSQL)
		}
	}
}

// validWebhookDelivery 接受规范 DELIVERED / 非 DELIVERED 样例,拒绝越界 / 非法枚举 /
// version 越界 / attempt 负 / HTTP 状态越界 / 终态不一致 / last_error_code 越界 /
// 强制时间戳零值 / 可空时间戳零值。
func TestValidWebhookDelivery(t *testing.T) {
	if !validWebhookDelivery(adminWebhookDeliveryReadSample()) {
		t.Fatalf("valid DELIVERED sample rejected")
	}
	// 非 DELIVERED 变体:delivered_at 空、last_http_status 为一个失败状态、last_error_code 存在。
	retrying := adminWebhookDeliveryReadSample()
	retrying.Status = "RETRYING"
	retrying.DeliveredAt = nil
	retryStatus := 503
	retrying.LastHTTPStatus = &retryStatus
	retryErr := "HTTP_503"
	retrying.LastErrorCode = &retryErr
	if !validWebhookDelivery(retrying) {
		t.Fatalf("valid non-DELIVERED sample rejected")
	}

	mutate := func(f func(*WebhookDelivery)) WebhookDelivery {
		item := adminWebhookDeliveryReadSample()
		f(&item)
		return item
	}
	zero := time.Time{}
	emptyCode := ""
	longCode := strings.Repeat("x", 65)
	lowStatus := 99
	highStatus := 600
	notFound := 404
	invalid := map[string]WebhookDelivery{
		"empty delivery no":       mutate(func(p *WebhookDelivery) { p.DeliveryNo = "" }),
		"delivery no too long":    mutate(func(p *WebhookDelivery) { p.DeliveryNo = strings.Repeat("x", 41) }),
		"empty event no":          mutate(func(p *WebhookDelivery) { p.EventNo = "" }),
		"empty invoice no":        mutate(func(p *WebhookDelivery) { p.InvoiceNo = "" }),
		"empty event type":        mutate(func(p *WebhookDelivery) { p.EventType = "" }),
		"event type too long":     mutate(func(p *WebhookDelivery) { p.EventType = strings.Repeat("x", 97) }),
		"empty callback url":      mutate(func(p *WebhookDelivery) { p.CallbackURL = "" }),
		"callback url too long":   mutate(func(p *WebhookDelivery) { p.CallbackURL = strings.Repeat("x", 2049) }),
		"unknown status":          mutate(func(p *WebhookDelivery) { p.Status = "SENT" }),
		"zero invoice version":    mutate(func(p *WebhookDelivery) { p.InvoiceVersion = 0 }),
		"zero endpoint version":   mutate(func(p *WebhookDelivery) { p.EndpointConfigVersion = 0 }),
		"negative attempt count":  mutate(func(p *WebhookDelivery) { p.AttemptCount = -1 }),
		"http status too low":     mutate(func(p *WebhookDelivery) { p.LastHTTPStatus = &lowStatus }),
		"http status too high":    mutate(func(p *WebhookDelivery) { p.LastHTTPStatus = &highStatus }),
		"delivered without ts":    mutate(func(p *WebhookDelivery) { p.DeliveredAt = nil }),
		"delivered without http":  mutate(func(p *WebhookDelivery) { p.LastHTTPStatus = nil }),
		"delivered http not 2xx":  mutate(func(p *WebhookDelivery) { p.LastHTTPStatus = &notFound }),
		"non-delivered with ts": mutate(func(p *WebhookDelivery) {
			p.Status = "RETRYING"
			// DeliveredAt 保留样例的非空值 → 非 DELIVERED 却有 delivered_at,非法。
		}),
		"empty last error code": mutate(func(p *WebhookDelivery) { p.LastErrorCode = &emptyCode }),
		"long last error code":  mutate(func(p *WebhookDelivery) { p.LastErrorCode = &longCode }),
		"zero next attempt at":  mutate(func(p *WebhookDelivery) { p.NextAttemptAt = zero }),
		"zero created at":       mutate(func(p *WebhookDelivery) { p.CreatedAt = zero }),
		"zero updated at":       mutate(func(p *WebhookDelivery) { p.UpdatedAt = zero }),
		"delivered zero ts":     mutate(func(p *WebhookDelivery) { p.DeliveredAt = &zero }),
	}
	for name, item := range invalid {
		if validWebhookDelivery(item) {
			t.Fatalf("invalid webhook delivery accepted (%s): %#v", name, item)
		}
	}
}
