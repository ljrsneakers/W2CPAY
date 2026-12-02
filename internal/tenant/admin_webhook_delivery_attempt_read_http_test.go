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

// adminWebhookDeliveryAttemptTestUUID 是一个既通过 auth.isCanonicalRFCUUID(version 7 /
// variant 0x80)又通过 validCanonicalUUID(小写 hex + dash 定位)的规范 RFC UUID,
// 用于合成 merchant 范围授权与游标 id。
const adminWebhookDeliveryAttemptTestUUID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminWebhookDeliveryAttemptReaderFake struct {
	page        Page[WebhookDeliveryAttempt]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminWebhookDeliveryAttemptReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[WebhookDeliveryAttempt], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// webhookDeliveryAttemptRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type webhookDeliveryAttemptRepositoryFake struct {
	rows      []webhookDeliveryAttemptRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor webhookDeliveryAttemptCursor
	gotLimit  int
}

func (f *webhookDeliveryAttemptRepositoryFake) ListWebhookDeliveryAttempts(
	_ context.Context,
	scope AuthorizationScope,
	cursor webhookDeliveryAttemptCursor,
	fetchLimit int,
) ([]webhookDeliveryAttemptRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminWebhookDeliveryAttemptReadTestHandler(t *testing.T, reader AdminWebhookDeliveryAttemptReader, principals auth.AdminRequestPrincipalProvider) *AdminWebhookDeliveryAttemptReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminWebhookDeliveryAttemptReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct webhook delivery attempt read handler: %v", err)
	}
	return handler
}

// adminWebhookDeliveryAttemptPlatformAuthorization 授予平台范围的 setting.read。
func adminWebhookDeliveryAttemptPlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminWebhookDeliveryAttemptMerchantAuthorization 授予 merchant 范围的 setting.read——
// webhook 投递尝试是全局平台取证数据,服务层对 merchant-only 授予须 fail-closed 为 403。
func adminWebhookDeliveryAttemptMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminWebhookDeliveryAttemptTestUUID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

// adminWebhookDeliveryAttemptReadSample 返回一条 SUCCEEDED、终态一致的规范样例(公共业务标识
// 与网络地址刻意非 UUID 形态,以满足 bare-uuid 泄漏断言)。
func adminWebhookDeliveryAttemptReadSample() WebhookDeliveryAttempt {
	completedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	status := 200
	resolvedIP := "203.0.113.7"
	remoteIP := "203.0.113.7"
	digest := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	duration := int64(842)
	return WebhookDeliveryAttempt{
		DeliveryNo:         "whd_0000000000000000000000000000a1b2",
		AttemptNo:          2,
		Outcome:            "SUCCEEDED",
		ResponseStatus:     &status,
		ResolvedIP:         &resolvedIP,
		RemoteIP:           &remoteIP,
		ResponseBodySHA256: &digest,
		ErrorCode:          nil,
		DurationMS:         &duration,
		StartedAt:          time.Date(2026, 1, 2, 3, 4, 4, 0, time.UTC),
		CompletedAt:        &completedAt,
		NextRetryAt:        nil,
	}
}

// adminWebhookDeliveryAttemptRetryableSample 返回一条 RETRYABLE_FAILURE、终态一致的样例
// (completed_at 非空、error_code 非空、next_retry_at 非空)。
func adminWebhookDeliveryAttemptRetryableSample() WebhookDeliveryAttempt {
	completedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	nextRetryAt := time.Date(2026, 1, 2, 3, 9, 5, 0, time.UTC)
	status := 503
	errCode := "HTTP_503"
	duration := int64(120)
	return WebhookDeliveryAttempt{
		DeliveryNo:     "whd_0000000000000000000000000000a1b2",
		AttemptNo:      1,
		Outcome:        "RETRYABLE_FAILURE",
		ResponseStatus: &status,
		ErrorCode:      &errCode,
		DurationMS:     &duration,
		StartedAt:      time.Date(2026, 1, 2, 3, 4, 4, 0, time.UTC),
		CompletedAt:    &completedAt,
		NextRetryAt:    &nextRetryAt,
	}
}

// adminWebhookDeliveryAttemptInProgressSample 返回一条 IN_PROGRESS 样例(completed_at /
// duration_ms / next_retry_at 全空,尚在进行)。
func adminWebhookDeliveryAttemptInProgressSample() WebhookDeliveryAttempt {
	return WebhookDeliveryAttempt{
		DeliveryNo: "whd_0000000000000000000000000000a1b2",
		AttemptNo:  3,
		Outcome:    "IN_PROGRESS",
		StartedAt:  time.Date(2026, 1, 2, 3, 4, 4, 0, time.UTC),
	}
}

// adminWebhookDeliveryAttemptLeaseExpiredSample 返回一条 LEASE_EXPIRED 样例(completed_at /
// error_code 非空、next_retry_at 空)。
func adminWebhookDeliveryAttemptLeaseExpiredSample() WebhookDeliveryAttempt {
	completedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	errCode := "LEASE_TIMEOUT"
	return WebhookDeliveryAttempt{
		DeliveryNo:  "whd_0000000000000000000000000000a1b2",
		AttemptNo:   4,
		Outcome:     "LEASE_EXPIRED",
		ErrorCode:   &errCode,
		StartedAt:   time.Date(2026, 1, 2, 3, 4, 4, 0, time.UTC),
		CompletedAt: &completedAt,
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(attempt.id / delivery_id / lease_owner)、
// 租约 plumbing(lease_owner / lease_generation / lease_expires_at)、签名 plumbing
// (secret_version / protocol_signature_version / request_timestamp)、响应正文切片
// (response_body_truncated)或其原始列名(response_body_digest)、原始签名载荷
// (payload_json / payload_bytes)。resolved_ip / remote_ip / response_body_sha256 是本 reader
// 刻意投影的合法取证字段,故不在泄漏列表内。
func assertWebhookDeliveryAttemptResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "delivery_id", "lease_owner", "lease_generation",
		"lease_expires_at", "request_timestamp", "protocol_signature_version",
		"secret_version", "response_body_truncated", "response_body_digest",
		"payload_json", "payload_bytes",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminWebhookDeliveryAttemptReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminWebhookDeliveryAttemptPlatformAuthorization(t)
	nextCursor := encodeWebhookDeliveryAttemptCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminWebhookDeliveryAttemptReaderFake{page: Page[WebhookDeliveryAttempt]{
		Items:      []WebhookDeliveryAttempt{adminWebhookDeliveryAttemptReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWebhookDeliveryAttemptReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-delivery-attempts?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListWebhookDeliveryAttempts(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertWebhookDeliveryAttemptResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				DeliveryNo         string  `json:"delivery_no"`
				AttemptNo          int     `json:"attempt_no"`
				Outcome            string  `json:"outcome"`
				ResponseStatus     *int    `json:"response_status"`
				ResolvedIP         *string `json:"resolved_ip"`
				RemoteIP           *string `json:"remote_ip"`
				ResponseBodySHA256 *string `json:"response_body_sha256"`
				DurationMS         *int64  `json:"duration_ms"`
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
		item.AttemptNo != 2 ||
		item.Outcome != "SUCCEEDED" ||
		item.ResponseStatus == nil || *item.ResponseStatus != 200 ||
		item.ResolvedIP == nil || *item.ResolvedIP != "203.0.113.7" ||
		item.RemoteIP == nil || *item.RemoteIP != "203.0.113.7" ||
		item.ResponseBodySHA256 == nil ||
		*item.ResponseBodySHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ||
		item.DurationMS == nil || *item.DurationMS != 842 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminWebhookDeliveryAttemptReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminWebhookDeliveryAttemptReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookDeliveryAttemptPlatformAuthorization(t)}}
			handler := newAdminWebhookDeliveryAttemptReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-delivery-attempts", nil)
			recorder := httptest.NewRecorder()
			handler.ListWebhookDeliveryAttempts(recorder, request)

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
func TestAdminWebhookDeliveryAttemptReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminWebhookDeliveryAttemptReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookDeliveryAttemptPlatformAuthorization(t)}}
	handler := newAdminWebhookDeliveryAttemptReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/webhook-delivery-attempts", nil)
	recorder := httptest.NewRecorder()
	handler.ListWebhookDeliveryAttempts(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400(webhook 投递尝试台账只接受 limit / cursor)。
func TestAdminWebhookDeliveryAttemptReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"delivery_no=whd_1",
		"outcome=SUCCEEDED",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminWebhookDeliveryAttemptReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookDeliveryAttemptPlatformAuthorization(t)}}
			handler := newAdminWebhookDeliveryAttemptReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-delivery-attempts?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListWebhookDeliveryAttempts(recorder, request)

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
func TestAdminWebhookDeliveryAttemptServiceListPlatformScope(t *testing.T) {
	repository := &webhookDeliveryAttemptRepositoryFake{
		rows: []webhookDeliveryAttemptRow{{
			entry:  adminWebhookDeliveryAttemptReadSample(),
			cursor: encodeWebhookDeliveryAttemptCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminWebhookDeliveryAttemptService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminWebhookDeliveryAttemptPlatformAuthorization(t),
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

// 仅持 merchant 范围 setting.read 时,webhook 投递尝试是全局平台取证数据,服务层须 fail-closed
// 为 403,绝不查询仓储。
func TestAdminWebhookDeliveryAttemptServiceListForbidsMerchantScope(t *testing.T) {
	repository := &webhookDeliveryAttemptRepositoryFake{}
	service, err := NewAdminWebhookDeliveryAttemptService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminWebhookDeliveryAttemptMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminWebhookDeliveryAttemptServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &webhookDeliveryAttemptRepositoryFake{}
	service, err := NewAdminWebhookDeliveryAttemptService(repository)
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

// webhookDeliveryAttemptEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储实际
// 传给 Query 的 SQL 与参数,无需构造真实结果集。
type webhookDeliveryAttemptEmptyRows struct{}

func (webhookDeliveryAttemptEmptyRows) Next() bool          { return false }
func (webhookDeliveryAttemptEmptyRows) Scan(_ ...any) error { return nil }
func (webhookDeliveryAttemptEmptyRows) Err() error          { return nil }
func (webhookDeliveryAttemptEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样传给 definer
// 函数调用:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminWebhookDeliveryAttemptRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return webhookDeliveryAttemptEmptyRows{}, nil
		},
	}
	repository, err := newPostgresWebhookDeliveryAttemptRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListWebhookDeliveryAttempts(context.Background(), scope, webhookDeliveryAttemptCursor{}, 10)
	if err != nil {
		t.Fatalf("ListWebhookDeliveryAttempts: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listWebhookDeliveryAttemptsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != webhookDeliveryAttemptCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样传给 definer 函数调用。
func TestAdminWebhookDeliveryAttemptRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return webhookDeliveryAttemptEmptyRows{}, nil
		},
	}
	repository, err := newPostgresWebhookDeliveryAttemptRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := webhookDeliveryAttemptCursor{present: true, id: adminWebhookDeliveryAttemptTestUUID}
	if _, err := repository.ListWebhookDeliveryAttempts(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListWebhookDeliveryAttempts: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminWebhookDeliveryAttemptTestUUID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// SQL 必经 SECURITY DEFINER 函数读取,绝不直读原始表、绝不 SELECT 通配符或原始正文 / 密钥。
func TestAdminWebhookDeliveryAttemptReadSQLCallsDefinerNoRawTable(t *testing.T) {
	normalized := strings.Join(strings.Fields(listWebhookDeliveryAttemptsSQL), " ")
	if !strings.Contains(
		normalized,
		"webhook.admin_list_webhook_delivery_attempts_v1($1::boolean, $2::uuid, $3::integer)",
	) {
		t.Fatalf("SQL does not call the definer reader function:\n%s", listWebhookDeliveryAttemptsSQL)
	}
	if !strings.Contains(normalized, "SELECT item, cursor_id") {
		t.Fatalf("SQL missing curated (item, cursor_id) projection:\n%s", listWebhookDeliveryAttemptsSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"FROM webhook.delivery_attempts",
		"response_body_truncated",
		"secret_version",
		"lease_owner",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (definer boundary bypass / secret leak):\n%s", forbidden, listWebhookDeliveryAttemptsSQL)
		}
	}
}

// validWebhookDeliveryAttempt 接受规范 SUCCEEDED / RETRYABLE_FAILURE / IN_PROGRESS /
// LEASE_EXPIRED 样例,拒绝越界 / 非法枚举 / attempt 越界 / HTTP 状态越界 / duration 负 /
// sha256 形态非法 / IP 越界 / 强制时间戳零值 / completed 早于 started / completion 状态机
// 不一致 / error_code 越界。
func TestValidWebhookDeliveryAttempt(t *testing.T) {
	valid := map[string]WebhookDeliveryAttempt{
		"succeeded":     adminWebhookDeliveryAttemptReadSample(),
		"retryable":     adminWebhookDeliveryAttemptRetryableSample(),
		"in progress":   adminWebhookDeliveryAttemptInProgressSample(),
		"lease expired": adminWebhookDeliveryAttemptLeaseExpiredSample(),
	}
	for name, item := range valid {
		if !validWebhookDeliveryAttempt(item) {
			t.Fatalf("valid sample rejected (%s): %#v", name, item)
		}
	}

	mutate := func(f func(*WebhookDeliveryAttempt)) WebhookDeliveryAttempt {
		item := adminWebhookDeliveryAttemptReadSample()
		f(&item)
		return item
	}
	mutateRetryable := func(f func(*WebhookDeliveryAttempt)) WebhookDeliveryAttempt {
		item := adminWebhookDeliveryAttemptRetryableSample()
		f(&item)
		return item
	}
	mutateInProgress := func(f func(*WebhookDeliveryAttempt)) WebhookDeliveryAttempt {
		item := adminWebhookDeliveryAttemptInProgressSample()
		f(&item)
		return item
	}
	zero := time.Time{}
	lowStatus := 99
	highStatus := 600
	notFound := 404
	negDuration := int64(-1)
	badLenDigest := strings.Repeat("a", 63)
	nonHexDigest := strings.Repeat("a", 63) + "g"
	upperDigest := strings.Repeat("A", 64)
	emptyCode := ""
	longCode := strings.Repeat("x", 65)
	longIP := strings.Repeat("a", 46)
	emptyIP := ""
	setTime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	beforeStart := time.Date(2026, 1, 2, 3, 4, 3, 0, time.UTC)

	invalid := map[string]WebhookDeliveryAttempt{
		"empty delivery no":      mutate(func(p *WebhookDeliveryAttempt) { p.DeliveryNo = "" }),
		"delivery no too long":   mutate(func(p *WebhookDeliveryAttempt) { p.DeliveryNo = strings.Repeat("x", 41) }),
		"unknown outcome":        mutate(func(p *WebhookDeliveryAttempt) { p.Outcome = "RETRIED" }),
		"zero attempt no":        mutate(func(p *WebhookDeliveryAttempt) { p.AttemptNo = 0 }),
		"negative attempt no":    mutate(func(p *WebhookDeliveryAttempt) { p.AttemptNo = -1 }),
		"status too low":         mutate(func(p *WebhookDeliveryAttempt) { p.ResponseStatus = &lowStatus }),
		"status too high":        mutate(func(p *WebhookDeliveryAttempt) { p.ResponseStatus = &highStatus }),
		"negative duration":      mutate(func(p *WebhookDeliveryAttempt) { p.DurationMS = &negDuration }),
		"digest bad length":      mutate(func(p *WebhookDeliveryAttempt) { p.ResponseBodySHA256 = &badLenDigest }),
		"digest non hex":         mutate(func(p *WebhookDeliveryAttempt) { p.ResponseBodySHA256 = &nonHexDigest }),
		"digest uppercase":       mutate(func(p *WebhookDeliveryAttempt) { p.ResponseBodySHA256 = &upperDigest }),
		"resolved ip too long":   mutate(func(p *WebhookDeliveryAttempt) { p.ResolvedIP = &longIP }),
		"remote ip empty":        mutate(func(p *WebhookDeliveryAttempt) { p.RemoteIP = &emptyIP }),
		"zero started at":        mutate(func(p *WebhookDeliveryAttempt) { p.StartedAt = zero }),
		"completed before start": mutate(func(p *WebhookDeliveryAttempt) { p.CompletedAt = &beforeStart }),
		"succeeded no completed": mutate(func(p *WebhookDeliveryAttempt) { p.CompletedAt = nil }),
		"succeeded no status":    mutate(func(p *WebhookDeliveryAttempt) { p.ResponseStatus = nil }),
		"succeeded http not 2xx": mutate(func(p *WebhookDeliveryAttempt) { p.ResponseStatus = &notFound }),
		"succeeded with error":   mutate(func(p *WebhookDeliveryAttempt) { p.ErrorCode = &longCode }),
		"succeeded with retry":   mutate(func(p *WebhookDeliveryAttempt) { p.NextRetryAt = &setTime }),
		"retryable empty code":   mutateRetryable(func(p *WebhookDeliveryAttempt) { p.ErrorCode = &emptyCode }),
		"retryable long code":    mutateRetryable(func(p *WebhookDeliveryAttempt) { p.ErrorCode = &longCode }),
		"retryable no next":      mutateRetryable(func(p *WebhookDeliveryAttempt) { p.NextRetryAt = nil }),
		"retryable no completed": mutateRetryable(func(p *WebhookDeliveryAttempt) { p.CompletedAt = nil }),
		"retryable zero next":    mutateRetryable(func(p *WebhookDeliveryAttempt) { p.NextRetryAt = &zero }),
		"in progress completed":  mutateInProgress(func(p *WebhookDeliveryAttempt) { p.CompletedAt = &setTime }),
		"in progress duration":   mutateInProgress(func(p *WebhookDeliveryAttempt) { p.DurationMS = &negDuration }),
	}
	for name, item := range invalid {
		if validWebhookDeliveryAttempt(item) {
			t.Fatalf("invalid webhook delivery attempt accepted (%s): %#v", name, item)
		}
	}
}
