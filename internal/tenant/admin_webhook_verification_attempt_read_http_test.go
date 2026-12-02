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

// adminWebhookVerificationAttemptTestUUID 是一个既通过 auth.isCanonicalRFCUUID(version 7 /
// variant 0x80)又通过 validCanonicalUUID(小写 hex + dash 定位)的规范 RFC UUID,
// 用于合成 merchant 范围授权与游标 id。
const adminWebhookVerificationAttemptTestUUID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminWebhookVerificationAttemptReaderFake struct {
	page        Page[WebhookVerificationAttempt]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminWebhookVerificationAttemptReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[WebhookVerificationAttempt], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// webhookVerificationAttemptRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type webhookVerificationAttemptRepositoryFake struct {
	rows      []webhookVerificationAttemptRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor webhookVerificationAttemptCursor
	gotLimit  int
}

func (f *webhookVerificationAttemptRepositoryFake) ListWebhookVerificationAttempts(
	_ context.Context,
	scope AuthorizationScope,
	cursor webhookVerificationAttemptCursor,
	fetchLimit int,
) ([]webhookVerificationAttemptRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminWebhookVerificationAttemptReadTestHandler(t *testing.T, reader AdminWebhookVerificationAttemptReader, principals auth.AdminRequestPrincipalProvider) *AdminWebhookVerificationAttemptReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminWebhookVerificationAttemptReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct webhook verification attempt read handler: %v", err)
	}
	return handler
}

// adminWebhookVerificationAttemptPlatformAuthorization 授予平台范围的 setting.read。
func adminWebhookVerificationAttemptPlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminWebhookVerificationAttemptMerchantAuthorization 授予 merchant 范围的 setting.read——
// webhook 验证尝试是全局平台取证数据,服务层对 merchant-only 授予须 fail-closed 为 403。
func adminWebhookVerificationAttemptMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminWebhookVerificationAttemptTestUUID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

// adminWebhookVerificationAttemptVerifiedSample 返回一条 VERIFIED、生命周期一致的规范样例
// (公共业务标识与网络地址刻意非 UUID 形态,以满足 bare-uuid 泄漏断言)。
func adminWebhookVerificationAttemptVerifiedSample() WebhookVerificationAttempt {
	verifiedAt := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	resolvedIP := "203.0.113.7"
	remoteIP := "203.0.113.7"
	evidence := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	return WebhookVerificationAttempt{
		EndpointNo:            "whep_2B3C4D5E6F7H8J9K0M1N2P3Q4R",
		EndpointHost:          "merchant.example.com",
		EndpointURL:           "https://merchant.example.com/webhooks/w2c",
		EndpointConfigVersion: 3,
		Status:                "VERIFIED",
		EvidenceSHA256:        &evidence,
		ResolvedIP:            &resolvedIP,
		RemoteIP:              &remoteIP,
		FailureCode:           nil,
		ExpiresAt:             time.Date(2026, 1, 2, 3, 14, 0, 0, time.UTC),
		VerifiedAt:            &verifiedAt,
		ConsumedAt:            nil,
		FailedAt:              nil,
		CreatedAt:             time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
	}
}

// adminWebhookVerificationAttemptConsumedSample 返回一条 CONSUMED、生命周期一致的样例
// (evidence / resolved_ip / remote_ip / verified_at / consumed_at 全非空,failure 族空)。
func adminWebhookVerificationAttemptConsumedSample() WebhookVerificationAttempt {
	verifiedAt := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	consumedAt := time.Date(2026, 1, 2, 3, 6, 0, 0, time.UTC)
	resolvedIP := "198.51.100.9"
	remoteIP := "198.51.100.9"
	evidence := strings.Repeat("a", 64)
	return WebhookVerificationAttempt{
		EndpointNo:            "whep_2B3C4D5E6F7H8J9K0M1N2P3Q4R",
		EndpointHost:          "merchant.example.com",
		EndpointURL:           "https://merchant.example.com/webhooks/w2c",
		EndpointConfigVersion: 3,
		Status:                "CONSUMED",
		EvidenceSHA256:        &evidence,
		ResolvedIP:            &resolvedIP,
		RemoteIP:              &remoteIP,
		ExpiresAt:             time.Date(2026, 1, 2, 3, 14, 0, 0, time.UTC),
		VerifiedAt:            &verifiedAt,
		ConsumedAt:            &consumedAt,
		CreatedAt:             time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
	}
}

// adminWebhookVerificationAttemptPendingSample 返回一条 PENDING 样例(全部结局字段为空,
// 尚在等待验证)。
func adminWebhookVerificationAttemptPendingSample() WebhookVerificationAttempt {
	return WebhookVerificationAttempt{
		EndpointNo:            "whep_2B3C4D5E6F7H8J9K0M1N2P3Q4R",
		EndpointHost:          "merchant.example.com",
		EndpointURL:           "https://merchant.example.com/webhooks/w2c",
		EndpointConfigVersion: 3,
		Status:                "PENDING",
		ExpiresAt:             time.Date(2026, 1, 2, 3, 14, 0, 0, time.UTC),
		CreatedAt:             time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
	}
}

// adminWebhookVerificationAttemptFailedSample 返回一条 FAILED 样例(failure_code / failed_at
// 非空,evidence / ip / verified / consumed 全空)。
func adminWebhookVerificationAttemptFailedSample() WebhookVerificationAttempt {
	failedAt := time.Date(2026, 1, 2, 3, 5, 30, 0, time.UTC)
	failureCode := "DNS_REBIND_DETECTED"
	return WebhookVerificationAttempt{
		EndpointNo:            "whep_2B3C4D5E6F7H8J9K0M1N2P3Q4R",
		EndpointHost:          "merchant.example.com",
		EndpointURL:           "https://merchant.example.com/webhooks/w2c",
		EndpointConfigVersion: 3,
		Status:                "FAILED",
		FailureCode:           &failureCode,
		ExpiresAt:             time.Date(2026, 1, 2, 3, 14, 0, 0, time.UTC),
		FailedAt:              &failedAt,
		CreatedAt:             time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(attempt.id / endpoint_id / lease_owner)、
// 租约 plumbing(lease_owner / lease_generation / locked_until)、挑战 / 机密族
// (challenge_ciphertext / challenge_nonce / challenge_key_version / challenge_digest /
// url_digest)或 evidence 原始列名(evidence_digest)、端点内部归属(merchant_id / store_id)。
// resolved_ip / remote_ip / evidence_sha256 / failure_code 是本 reader 刻意投影的合法取证字段,
// 故不在泄漏列表内。
func assertWebhookVerificationAttemptResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "endpoint_id", "lease_owner", "lease_generation",
		"locked_until", "challenge_ciphertext", "challenge_nonce",
		"challenge_key_version", "challenge_digest", "url_digest",
		"evidence_digest", "merchant_id", "store_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminWebhookVerificationAttemptReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminWebhookVerificationAttemptPlatformAuthorization(t)
	nextCursor := encodeWebhookVerificationAttemptCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminWebhookVerificationAttemptReaderFake{page: Page[WebhookVerificationAttempt]{
		Items:      []WebhookVerificationAttempt{adminWebhookVerificationAttemptVerifiedSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWebhookVerificationAttemptReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-verification-attempts?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListWebhookVerificationAttempts(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertWebhookVerificationAttemptResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				EndpointNo            string  `json:"endpoint_no"`
				EndpointHost          string  `json:"endpoint_host"`
				EndpointURL           string  `json:"endpoint_url"`
				EndpointConfigVersion int64   `json:"endpoint_config_version"`
				Status                string  `json:"status"`
				EvidenceSHA256        *string `json:"evidence_sha256"`
				ResolvedIP            *string `json:"resolved_ip"`
				RemoteIP              *string `json:"remote_ip"`
				FailureCode           *string `json:"failure_code"`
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
	if item.EndpointNo != "whep_2B3C4D5E6F7H8J9K0M1N2P3Q4R" ||
		item.EndpointHost != "merchant.example.com" ||
		item.EndpointURL != "https://merchant.example.com/webhooks/w2c" ||
		item.EndpointConfigVersion != 3 ||
		item.Status != "VERIFIED" ||
		item.EvidenceSHA256 == nil ||
		*item.EvidenceSHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ||
		item.ResolvedIP == nil || *item.ResolvedIP != "203.0.113.7" ||
		item.RemoteIP == nil || *item.RemoteIP != "203.0.113.7" ||
		item.FailureCode != nil ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminWebhookVerificationAttemptReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminWebhookVerificationAttemptReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookVerificationAttemptPlatformAuthorization(t)}}
			handler := newAdminWebhookVerificationAttemptReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-verification-attempts", nil)
			recorder := httptest.NewRecorder()
			handler.ListWebhookVerificationAttempts(recorder, request)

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
func TestAdminWebhookVerificationAttemptReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminWebhookVerificationAttemptReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookVerificationAttemptPlatformAuthorization(t)}}
	handler := newAdminWebhookVerificationAttemptReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/webhook-verification-attempts", nil)
	recorder := httptest.NewRecorder()
	handler.ListWebhookVerificationAttempts(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400(webhook 验证尝试台账只接受 limit / cursor)。
func TestAdminWebhookVerificationAttemptReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"endpoint_no=whep_1",
		"status=VERIFIED",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminWebhookVerificationAttemptReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWebhookVerificationAttemptPlatformAuthorization(t)}}
			handler := newAdminWebhookVerificationAttemptReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/webhook-verification-attempts?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListWebhookVerificationAttempts(recorder, request)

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
func TestAdminWebhookVerificationAttemptServiceListPlatformScope(t *testing.T) {
	repository := &webhookVerificationAttemptRepositoryFake{
		rows: []webhookVerificationAttemptRow{{
			entry:  adminWebhookVerificationAttemptVerifiedSample(),
			cursor: encodeWebhookVerificationAttemptCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminWebhookVerificationAttemptService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminWebhookVerificationAttemptPlatformAuthorization(t),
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

// 仅持 merchant 范围 setting.read 时,webhook 验证尝试是全局平台取证数据,服务层须 fail-closed
// 为 403,绝不查询仓储。
func TestAdminWebhookVerificationAttemptServiceListForbidsMerchantScope(t *testing.T) {
	repository := &webhookVerificationAttemptRepositoryFake{}
	service, err := NewAdminWebhookVerificationAttemptService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminWebhookVerificationAttemptMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminWebhookVerificationAttemptServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &webhookVerificationAttemptRepositoryFake{}
	service, err := NewAdminWebhookVerificationAttemptService(repository)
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

// webhookVerificationAttemptEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储
// 实际传给 Query 的 SQL 与参数,无需构造真实结果集。
type webhookVerificationAttemptEmptyRows struct{}

func (webhookVerificationAttemptEmptyRows) Next() bool          { return false }
func (webhookVerificationAttemptEmptyRows) Scan(_ ...any) error { return nil }
func (webhookVerificationAttemptEmptyRows) Err() error          { return nil }
func (webhookVerificationAttemptEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样传给 definer
// 函数调用:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminWebhookVerificationAttemptRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return webhookVerificationAttemptEmptyRows{}, nil
		},
	}
	repository, err := newPostgresWebhookVerificationAttemptRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListWebhookVerificationAttempts(context.Background(), scope, webhookVerificationAttemptCursor{}, 10)
	if err != nil {
		t.Fatalf("ListWebhookVerificationAttempts: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listWebhookVerificationAttemptsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != webhookVerificationAttemptCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样传给 definer 函数调用。
func TestAdminWebhookVerificationAttemptRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return webhookVerificationAttemptEmptyRows{}, nil
		},
	}
	repository, err := newPostgresWebhookVerificationAttemptRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := webhookVerificationAttemptCursor{present: true, id: adminWebhookVerificationAttemptTestUUID}
	if _, err := repository.ListWebhookVerificationAttempts(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListWebhookVerificationAttempts: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminWebhookVerificationAttemptTestUUID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// SQL 必经 SECURITY DEFINER 函数读取,绝不直读原始表、绝不 SELECT 通配符或原始挑战 / 密钥。
func TestAdminWebhookVerificationAttemptReadSQLCallsDefinerNoRawTable(t *testing.T) {
	normalized := strings.Join(strings.Fields(listWebhookVerificationAttemptsSQL), " ")
	if !strings.Contains(
		normalized,
		"webhook.admin_list_webhook_verification_attempts_v1($1::boolean, $2::uuid, $3::integer)",
	) {
		t.Fatalf("SQL does not call the definer reader function:\n%s", listWebhookVerificationAttemptsSQL)
	}
	if !strings.Contains(normalized, "SELECT item, cursor_id") {
		t.Fatalf("SQL missing curated (item, cursor_id) projection:\n%s", listWebhookVerificationAttemptsSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"FROM webhook.verification_attempts",
		"challenge_ciphertext",
		"challenge_digest",
		"url_digest",
		"lease_owner",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (definer boundary bypass / secret leak):\n%s", forbidden, listWebhookVerificationAttemptsSQL)
		}
	}
}

// validWebhookVerificationAttempt 接受规范 VERIFIED / CONSUMED / PENDING / FAILED 样例,拒绝
// 越界 / 非法枚举 / config 越界 / sha256 形态非法 / IP 越界 / 强制时间戳零值 / expires 不晚于
// created / 生命周期状态机不一致 / failure_code 越界。
func TestValidWebhookVerificationAttempt(t *testing.T) {
	valid := map[string]WebhookVerificationAttempt{
		"verified": adminWebhookVerificationAttemptVerifiedSample(),
		"consumed": adminWebhookVerificationAttemptConsumedSample(),
		"pending":  adminWebhookVerificationAttemptPendingSample(),
		"failed":   adminWebhookVerificationAttemptFailedSample(),
	}
	for name, item := range valid {
		if !validWebhookVerificationAttempt(item) {
			t.Fatalf("valid sample rejected (%s): %#v", name, item)
		}
	}

	mutate := func(f func(*WebhookVerificationAttempt)) WebhookVerificationAttempt {
		item := adminWebhookVerificationAttemptVerifiedSample()
		f(&item)
		return item
	}
	mutateFailed := func(f func(*WebhookVerificationAttempt)) WebhookVerificationAttempt {
		item := adminWebhookVerificationAttemptFailedSample()
		f(&item)
		return item
	}
	mutatePending := func(f func(*WebhookVerificationAttempt)) WebhookVerificationAttempt {
		item := adminWebhookVerificationAttemptPendingSample()
		f(&item)
		return item
	}
	zero := time.Time{}
	setTime := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	badLenEvidence := strings.Repeat("a", 63)
	nonHexEvidence := strings.Repeat("a", 63) + "g"
	upperEvidence := strings.Repeat("A", 64)
	validEvidence := strings.Repeat("a", 64)
	longIP := strings.Repeat("a", 46)
	emptyIP := ""
	emptyCode := ""
	validCode := "DNS_REBIND_DETECTED"
	longCode := strings.Repeat("x", 65)
	notAfter := time.Date(2026, 1, 2, 3, 3, 0, 0, time.UTC)

	invalid := map[string]WebhookVerificationAttempt{
		"empty endpoint no":       mutate(func(p *WebhookVerificationAttempt) { p.EndpointNo = "" }),
		"endpoint no too long":    mutate(func(p *WebhookVerificationAttempt) { p.EndpointNo = strings.Repeat("x", 41) }),
		"empty host":              mutate(func(p *WebhookVerificationAttempt) { p.EndpointHost = "" }),
		"url too short":           mutate(func(p *WebhookVerificationAttempt) { p.EndpointURL = "https://a" }),
		"zero config version":     mutate(func(p *WebhookVerificationAttempt) { p.EndpointConfigVersion = 0 }),
		"unknown status":          mutate(func(p *WebhookVerificationAttempt) { p.Status = "REVOKED" }),
		"evidence bad length":     mutate(func(p *WebhookVerificationAttempt) { p.EvidenceSHA256 = &badLenEvidence }),
		"evidence non hex":        mutate(func(p *WebhookVerificationAttempt) { p.EvidenceSHA256 = &nonHexEvidence }),
		"evidence uppercase":      mutate(func(p *WebhookVerificationAttempt) { p.EvidenceSHA256 = &upperEvidence }),
		"resolved ip too long":    mutate(func(p *WebhookVerificationAttempt) { p.ResolvedIP = &longIP }),
		"remote ip empty":         mutate(func(p *WebhookVerificationAttempt) { p.RemoteIP = &emptyIP }),
		"zero created at":         mutate(func(p *WebhookVerificationAttempt) { p.CreatedAt = zero }),
		"zero expires at":         mutate(func(p *WebhookVerificationAttempt) { p.ExpiresAt = zero }),
		"expires not after":       mutate(func(p *WebhookVerificationAttempt) { p.ExpiresAt = notAfter }),
		"verified no evidence":    mutate(func(p *WebhookVerificationAttempt) { p.EvidenceSHA256 = nil }),
		"verified no resolved":    mutate(func(p *WebhookVerificationAttempt) { p.ResolvedIP = nil }),
		"verified with consumed":  mutate(func(p *WebhookVerificationAttempt) { p.ConsumedAt = &setTime }),
		"verified with failure":   mutate(func(p *WebhookVerificationAttempt) { p.FailureCode = &validCode; p.FailedAt = &setTime }),
		"failed empty code":       mutateFailed(func(p *WebhookVerificationAttempt) { p.FailureCode = &emptyCode }),
		"failed long code":        mutateFailed(func(p *WebhookVerificationAttempt) { p.FailureCode = &longCode }),
		"failed no failed at":     mutateFailed(func(p *WebhookVerificationAttempt) { p.FailedAt = nil }),
		"failed with evidence":    mutateFailed(func(p *WebhookVerificationAttempt) { p.EvidenceSHA256 = &validEvidence }),
		"pending with verified":   mutatePending(func(p *WebhookVerificationAttempt) { p.VerifiedAt = &setTime }),
		"pending with failure":    mutatePending(func(p *WebhookVerificationAttempt) { p.FailedAt = &setTime }),
	}
	for name, item := range invalid {
		if validWebhookVerificationAttempt(item) {
			t.Fatalf("invalid webhook verification attempt accepted (%s): %#v", name, item)
		}
	}
}
