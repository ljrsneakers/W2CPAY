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

// adminSystemSettingTestUUID 是一个既通过 auth.isCanonicalRFCUUID(version 7 /
// variant 0x80)又通过 validCanonicalUUID(小写 hex + dash 定位)的规范 RFC UUID,
// 用于合成 merchant 范围授权与游标 id。
const adminSystemSettingTestUUID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminSystemSettingReaderFake struct {
	page        Page[SystemSetting]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminSystemSettingReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[SystemSetting], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// systemSettingRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type systemSettingRepositoryFake struct {
	rows      []systemSettingRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor systemSettingCursor
	gotLimit  int
}

func (f *systemSettingRepositoryFake) ListSystemSettings(
	_ context.Context,
	scope AuthorizationScope,
	cursor systemSettingCursor,
	fetchLimit int,
) ([]systemSettingRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminSystemSettingReadTestHandler(t *testing.T, reader AdminSystemSettingReader, principals auth.AdminRequestPrincipalProvider) *AdminSystemSettingReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminSystemSettingReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct system setting read handler: %v", err)
	}
	return handler
}

// adminSystemSettingPlatformAuthorization 授予平台范围的 setting.read。
func adminSystemSettingPlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminSystemSettingMerchantAuthorization 授予 merchant 范围的 setting.read——
// 系统配置是全局平台数据,服务层对 merchant-only 授予须 fail-closed 为 403。
func adminSystemSettingMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminSystemSettingTestUUID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

// adminSystemSettingPlaintextSample 返回一条非加密、值未隐藏的规范样例(值为 JSON 字符串,
// 原样透传;所有维度刻意非 UUID 形态,以满足 bare-uuid 泄漏断言)。
func adminSystemSettingPlaintextSample() SystemSetting {
	return SystemSetting{
		ScopeType:     "PLATFORM",
		SettingKey:    "payment.max_retry_count",
		IsEncrypted:   false,
		ValueWithheld: false,
		SettingValue:  json.RawMessage(`"prod-cluster-a"`),
		Version:       3,
		UpdatedAt:     time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// adminSystemSettingEncryptedSample 返回一条加密、值已隐藏的规范样例:value_withheld 为真、
// setting_value 为 JSON null(密文绝不携带)。
func adminSystemSettingEncryptedSample() SystemSetting {
	return SystemSetting{
		ScopeType:     "MERCHANT",
		SettingKey:    "wallet.signing_secret",
		IsEncrypted:   true,
		ValueWithheld: true,
		SettingValue:  json.RawMessage(`null`),
		Version:       7,
		UpdatedAt:     time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(system_settings.id / scope_id /
// updated_by)、加密元数据 key_version,或任何密文字节。
func assertSystemSettingResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "scope_id", "updated_by", "key_version",
		"CIPHERTEXT", "ciphertext",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminSystemSettingReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminSystemSettingPlatformAuthorization(t)
	nextCursor := encodeSystemSettingCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminSystemSettingReaderFake{page: Page[SystemSetting]{
		Items: []SystemSetting{
			adminSystemSettingPlaintextSample(),
			adminSystemSettingEncryptedSample(),
		},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminSystemSettingReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/system-settings?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListSystemSettings(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertSystemSettingResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				ScopeType     string          `json:"scope_type"`
				SettingKey    string          `json:"setting_key"`
				IsEncrypted   bool            `json:"is_encrypted"`
				ValueWithheld bool            `json:"value_withheld"`
				SettingValue  json.RawMessage `json:"setting_value"`
				Version       int64           `json:"version"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 2 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
	// 明文行:值原样透传为 JSON 字符串。
	plain := envelope.Data.Items[0]
	if plain.ScopeType != "PLATFORM" || plain.SettingKey != "payment.max_retry_count" ||
		plain.IsEncrypted || plain.ValueWithheld ||
		string(plain.SettingValue) != `"prod-cluster-a"` || plain.Version != 3 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected plaintext item: %#v cursor=%q", plain, envelope.Data.NextCursor)
	}
	// 加密行:value_withheld 为真、setting_value 为 JSON null(密文绝不出现)。
	enc := envelope.Data.Items[1]
	if !enc.IsEncrypted || !enc.ValueWithheld ||
		strings.TrimSpace(string(enc.SettingValue)) != "null" || enc.Version != 7 {
		t.Fatalf("encrypted item not masked: %#v", enc)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminSystemSettingReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminSystemSettingReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminSystemSettingPlatformAuthorization(t)}}
			handler := newAdminSystemSettingReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/system-settings", nil)
			recorder := httptest.NewRecorder()
			handler.ListSystemSettings(recorder, request)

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
func TestAdminSystemSettingReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminSystemSettingReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminSystemSettingPlatformAuthorization(t)}}
	handler := newAdminSystemSettingReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/system-settings", nil)
	recorder := httptest.NewRecorder()
	handler.ListSystemSettings(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400(系统配置台账只接受 limit / cursor)。
func TestAdminSystemSettingReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"setting_key=foo",
		"scope_type=PLATFORM",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminSystemSettingReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminSystemSettingPlatformAuthorization(t)}}
			handler := newAdminSystemSettingReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/system-settings?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListSystemSettings(recorder, request)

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
func TestAdminSystemSettingServiceListPlatformScope(t *testing.T) {
	repository := &systemSettingRepositoryFake{
		rows: []systemSettingRow{{
			entry:  adminSystemSettingPlaintextSample(),
			cursor: encodeSystemSettingCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminSystemSettingService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminSystemSettingPlatformAuthorization(t),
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

// 仅持 merchant 范围 setting.read 时,系统配置是全局平台数据,服务层须 fail-closed
// 为 403,绝不查询仓储。
func TestAdminSystemSettingServiceListForbidsMerchantScope(t *testing.T) {
	repository := &systemSettingRepositoryFake{}
	service, err := NewAdminSystemSettingService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminSystemSettingMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminSystemSettingServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &systemSettingRepositoryFake{}
	service, err := NewAdminSystemSettingService(repository)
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

// 机密纵深防御:即便仓储(在真实运行中不应发生)返回一条 is_encrypted=true 却携带密文
// 的行,服务层的 validSystemSetting 也必须拒绝整页为 ErrUnavailable,绝不把密文透传给
// 调用方。这与 SQL 内的 is_encrypted→NULL 遮罩互为双保险。
func TestAdminSystemSettingServiceRejectsLeakedEncryptedValue(t *testing.T) {
	leaked := adminSystemSettingEncryptedSample()
	leaked.SettingValue = json.RawMessage(`"CIPHERTEXT-must-never-appear"`)
	repository := &systemSettingRepositoryFake{
		rows: []systemSettingRow{{
			entry:  leaked,
			cursor: encodeSystemSettingCursor(adminSystemSettingTestUUID),
		}},
	}
	service, err := NewAdminSystemSettingService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminSystemSettingPlatformAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrUnavailable {
		t.Fatalf("err=%v want ErrUnavailable (leaked ciphertext must be rejected)", err)
	}
}

// systemSettingEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储实际传给
// Query 的 SQL 与参数,无需构造真实结果集。
type systemSettingEmptyRows struct{}

func (systemSettingEmptyRows) Next() bool          { return false }
func (systemSettingEmptyRows) Scan(_ ...any) error { return nil }
func (systemSettingEmptyRows) Err() error          { return nil }
func (systemSettingEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样传给 definer
// 函数调用:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminSystemSettingRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return systemSettingEmptyRows{}, nil
		},
	}
	repository, err := newPostgresSystemSettingRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListSystemSettings(context.Background(), scope, systemSettingCursor{}, 10)
	if err != nil {
		t.Fatalf("ListSystemSettings: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listSystemSettingsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != systemSettingCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样传给 definer 函数调用。
func TestAdminSystemSettingRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return systemSettingEmptyRows{}, nil
		},
	}
	repository, err := newPostgresSystemSettingRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := systemSettingCursor{present: true, id: adminSystemSettingTestUUID}
	if _, err := repository.ListSystemSettings(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListSystemSettings: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminSystemSettingTestUUID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// SQL 必经 SECURITY DEFINER 函数读取,绝不直读原始表、绝不 SELECT 通配符或原始 value /
// 加密元数据列。
func TestAdminSystemSettingReadSQLCallsDefinerNoRawTable(t *testing.T) {
	normalized := strings.Join(strings.Fields(listSystemSettingsSQL), " ")
	if !strings.Contains(
		normalized,
		"infra.admin_list_system_settings_v1($1::boolean, $2::uuid, $3::integer)",
	) {
		t.Fatalf("SQL does not call the definer reader function:\n%s", listSystemSettingsSQL)
	}
	if !strings.Contains(normalized, "SELECT item, cursor_id") {
		t.Fatalf("SQL missing curated (item, cursor_id) projection:\n%s", listSystemSettingsSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"FROM infra.system_settings",
		"setting_value",
		"key_version",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (definer boundary bypass / secret leak):\n%s", forbidden, listSystemSettingsSQL)
		}
	}
}

// validSystemSetting 接受规范明文 / 加密样例,拒绝越界 / 非法 scope / version 越界 /
// 强制时间戳零值,并强制机密不变量:加密行必被隐藏、被隐藏行的值必为 JSON null。
func TestValidSystemSetting(t *testing.T) {
	if !validSystemSetting(adminSystemSettingPlaintextSample()) {
		t.Fatalf("valid plaintext sample rejected")
	}
	if !validSystemSetting(adminSystemSettingEncryptedSample()) {
		t.Fatalf("valid encrypted (masked) sample rejected")
	}
	// 被隐藏的明文键(value_withheld=true,is_encrypted=false)且值为 null → 合法。
	withheldPlain := adminSystemSettingPlaintextSample()
	withheldPlain.SettingKey = "notify.webhook_url"
	withheldPlain.ValueWithheld = true
	withheldPlain.SettingValue = json.RawMessage(`null`)
	if !validSystemSetting(withheldPlain) {
		t.Fatalf("valid withheld plaintext sample rejected")
	}

	mutate := func(f func(*SystemSetting)) SystemSetting {
		item := adminSystemSettingPlaintextSample()
		f(&item)
		return item
	}
	invalid := map[string]SystemSetting{
		"unknown scope":         mutate(func(p *SystemSetting) { p.ScopeType = "GLOBAL" }),
		"empty scope":           mutate(func(p *SystemSetting) { p.ScopeType = "" }),
		"empty key":             mutate(func(p *SystemSetting) { p.SettingKey = "" }),
		"key too long":          mutate(func(p *SystemSetting) { p.SettingKey = strings.Repeat("x", 129) }),
		"zero version":          mutate(func(p *SystemSetting) { p.Version = 0 }),
		"negative version":      mutate(func(p *SystemSetting) { p.Version = -1 }),
		"zero updated at":       mutate(func(p *SystemSetting) { p.UpdatedAt = time.Time{} }),
		"encrypted not withheld": mutate(func(p *SystemSetting) {
			p.IsEncrypted = true
			p.ValueWithheld = false
			p.SettingValue = json.RawMessage(`null`)
		}),
		"encrypted value present": mutate(func(p *SystemSetting) {
			p.IsEncrypted = true
			p.ValueWithheld = true
			p.SettingValue = json.RawMessage(`"ciphertext"`)
		}),
		"withheld value present": mutate(func(p *SystemSetting) {
			p.ValueWithheld = true
			p.SettingValue = json.RawMessage(`"still-here"`)
		}),
	}
	for name, item := range invalid {
		if validSystemSetting(item) {
			t.Fatalf("invalid system setting accepted (%s): %#v", name, item)
		}
	}
}
