package tenant

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// encodeAuditCursorRaw 把任意原始串编码为 base64url 令牌，供构造畸形游标
// 测试用例；它不校验内容，仅复刻生产端的 base64url 载体。
func encodeAuditCursorRaw(raw string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

const adminAuditReadTestUUID = "018f5a3c-1b2d-7e4f-8a90-0123456789ab"

type adminAuditReaderFake struct {
	page        Page[AuditLog]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
	gotFilter   AuditListFilter
}

func (f *adminAuditReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions, filter AuditListFilter) (Page[AuditLog], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	f.gotFilter = filter
	return f.page, f.err
}

func newAdminAuditReadTestHandler(t *testing.T, reader AdminAuditReader, principals auth.AdminRequestPrincipalProvider) *AdminAuditReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminAuditReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct audit read handler: %v", err)
	}
	return handler
}

// adminAuditReadTestAuthorization 授予平台范围的 audit.read。
func adminAuditReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionAuditRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionAuditRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

func adminAuditReadSampleEntry() AuditLog {
	return AuditLog{
		Action:       "api_key.created",
		ResourceType: "API_KEY",
		ActorType:    "USER",
		Reason:       "rotated per key policy",
		CreatedAt:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

// assertAuditResponseHasNoInternalLeak 校验审计响应的数据载荷（data.items 数组
// 及其字段）不含任何内部标识或内部列：绝不出现内部 UUID、前后镜像快照、客户端
// IP / UA、请求关联 ID 或防篡改哈希。断言作用域刻意限定在 items 上——next_cursor
// 是合法内嵌 keyset (created_at, id) 的不透明分页令牌（见 encodeAuditCursor），
// 对整个 body 查裸串会把这一正当的游标载荷误判为泄露，故只针对 data 载荷。
func assertAuditResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	var envelope struct {
		Data struct {
			Items json.RawMessage `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &envelope); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	items := string(envelope.Data.Items)
	for _, leak := range []string{
		"\"id\"", "user_id", "merchant_id", "store_id", "resource_id",
		"mfa_step_up_id", "admin_step_up_grant_id", "old_data", "new_data",
		"ip_address", "user_agent", "request_id", "prev_hash", "entry_hash",
		adminAuditReadTestUUID,
	} {
		if strings.Contains(items, leak) {
			t.Fatalf("data items leaked %q: %s", leak, items)
		}
	}
}

func TestAdminAuditReadHTTPListOmitsInternalIdentifiers(t *testing.T) {
	authorization := adminAuditReadTestAuthorization(t)
	entry := adminAuditReadSampleEntry()
	nextCursor := encodeAuditCursor(entry.CreatedAt, adminAuditReadTestUUID)
	reader := &adminAuditReaderFake{page: Page[AuditLog]{
		Items:      []AuditLog{entry},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminAuditReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/audit-logs?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListAuditLogs(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertAuditResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				Action       string `json:"action"`
				ResourceType string `json:"resource_type"`
				ActorType    string `json:"actor_type"`
				Reason       string `json:"reason"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 ||
		envelope.Data.Items[0].Action != "api_key.created" ||
		envelope.Data.Items[0].ResourceType != "API_KEY" ||
		envelope.Data.Items[0].ActorType != "USER" ||
		envelope.Data.Items[0].Reason != "rotated per key policy" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected data: %#v", envelope)
	}

	// 明确记录并验证游标的设计事实：返回的 next_cursor 是不透明 base64url 令牌，
	// 解码后精确 round-trip 为 keyset 位置 "<created_at.UnixMicro()>.<id>"，且可被
	// decodeAuditCursor 成功解析。这把游标"确实内嵌 (created_at, id)"这一行为从此
	// 前被"隐藏"的暗示转为被文档化、被验证的不变量。
	decoded, err := base64.RawURLEncoding.DecodeString(envelope.Data.NextCursor)
	if err != nil {
		t.Fatalf("decode next_cursor base64url: %v", err)
	}
	wantPayload := strconv.FormatInt(entry.CreatedAt.UnixMicro(), 10) + "." + adminAuditReadTestUUID
	if string(decoded) != wantPayload {
		t.Fatalf("next_cursor payload = %q, want %q", string(decoded), wantPayload)
	}
	roundTrip, err := decodeAuditCursor(envelope.Data.NextCursor)
	if err != nil {
		t.Fatalf("decodeAuditCursor(next_cursor): %v", err)
	}
	if !roundTrip.present || roundTrip.id != adminAuditReadTestUUID ||
		!roundTrip.createdAt.Equal(entry.CreatedAt) {
		t.Fatalf("next_cursor round-trip mismatch: %#v", roundTrip)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminAuditReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminAuditReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAuditReadTestAuthorization(t)}}
			handler := newAdminAuditReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/audit-logs", nil)
			recorder := httptest.NewRecorder()
			handler.ListAuditLogs(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输/查询参数非法时必须先于主体解析和服务层被拒绝。
func TestAdminAuditReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		want   int
	}{
		{"wrong method", http.MethodPost, "/api/admin/v1/audit-logs", http.StatusMethodNotAllowed},
		{"unknown query param", http.MethodGet, "/api/admin/v1/audit-logs?foo=bar", http.StatusBadRequest},
		{"limit out of range", http.MethodGet, "/api/admin/v1/audit-logs?limit=0", http.StatusBadRequest},
		{"blank cursor", http.MethodGet, "/api/admin/v1/audit-logs?cursor=%20", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminAuditReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAuditReadTestAuthorization(t)}}
			handler := newAdminAuditReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(c.method, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.ListAuditLogs(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 不透明游标须精确 round-trip (created_at, id)：encode 后 decodeAuditCursor 必须
// 还原出完全相同的 keyset 位置。游标是分页位置而非保密边界——base64url 可逆，解码
// 即可得到内嵌的 (created_at, id)，故本用例不再断言"裸 UUID 不出现在令牌内"这类
// 虚假保证，只校验 round-trip 的正确性。
func TestAdminAuditCursorRoundTrip(t *testing.T) {
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 678901000, time.UTC)
	token := encodeAuditCursor(createdAt, adminAuditReadTestUUID)
	if !validAuditCursor(token) {
		t.Fatalf("valid cursor rejected: %q", token)
	}
	cursor, err := decodeAuditCursor(token)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cursor.present || cursor.id != adminAuditReadTestUUID ||
		!cursor.createdAt.Equal(createdAt) {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
}

// 恶意/畸形游标一律判为 ErrInvalidRequest（映射 400），绝不 panic。
func TestAdminAuditCursorRejectsMalformed(t *testing.T) {
	base := func(raw string) string {
		return encodeAuditCursorRaw(raw)
	}
	cases := []string{
		"",
		"not*base64*",
		base("noseparator"),
		base("."),
		base("123."),
		base(".00000000-0000-0000-0000-000000000000"),
		base("0.018f5a3c-1b2d-7e4f-8a90-0123456789ab"),    // micros 为零
		base("01.018f5a3c-1b2d-7e4f-8a90-0123456789ab"),   // 前导零
		base("123.not-a-valid-uuid-value-here-000000000"), // 非法 UUID
		base("123.018F5A3C-1B2D-7E4F-8A90-0123456789AB"),  // 非规范大写 UUID
	}
	for _, token := range cases {
		if validAuditCursor(token) {
			t.Fatalf("malformed cursor accepted: %q", token)
		}
		if _, err := decodeAuditCursor(token); err == nil {
			t.Fatalf("malformed cursor decoded without error: %q", token)
		}
	}
}
