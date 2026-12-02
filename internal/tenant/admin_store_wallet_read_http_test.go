package tenant

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	adminStoreWalletReadTestMerchantNo = "m_merchant0001"
	adminStoreWalletReadTestStoreNo    = "s_store0001"
	adminStoreWalletReadTestAddress    = "TJRabcdefghijklmnopqrstuvwxyz01234"
	// adminStoreWalletReadTestCursorUUID 是 wallet.wallets 内部主键的规范小写 UUID
	// 样例，仅用于游标 round-trip / 拒绝畸形的单元测试；它绝不出现在任何响应投影中。
	adminStoreWalletReadTestCursorUUID = "018f5a3c-1b2d-7e4f-8a90-0123456789ab"
)

type adminStoreWalletReaderFake struct {
	page           Page[StoreWallet]
	err            error
	calls          int
	gotAuth        *auth.Authorization
	gotMerchantNo  string
	gotListOptions ListOptions
}

func (f *adminStoreWalletReaderFake) List(_ context.Context, a *auth.Authorization, merchantNo string, options ListOptions) (Page[StoreWallet], error) {
	f.calls++
	f.gotAuth = a
	f.gotMerchantNo = merchantNo
	f.gotListOptions = options
	return f.page, f.err
}

func newAdminStoreWalletReadTestHandler(t *testing.T, reader AdminStoreWalletReader, principals auth.AdminRequestPrincipalProvider) *AdminStoreWalletReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminStoreWalletReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct store wallet read handler: %v", err)
	}
	return handler
}

// adminStoreWalletReadTestAuthorization 授予平台范围的 wallet.read。
func adminStoreWalletReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionWalletRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionWalletRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

func adminStoreWalletReadListRequest(merchantNo string) *http.Request {
	// 真实处理器仅通过 r.PathValue 读取路径参数，故请求行固定为合法字符串，
	// 再以 SetPathValue 显式注入（可能非法的）merchant_no。
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/merchants/"+adminStoreWalletReadTestMerchantNo+"/store-wallets?limit=25",
		nil,
	)
	request.SetPathValue("merchant_no", merchantNo)
	return request
}

func adminStoreWalletReadSample() StoreWallet {
	return StoreWallet{
		MerchantNo: adminStoreWalletReadTestMerchantNo,
		StoreNo:    adminStoreWalletReadTestStoreNo,
		Network:    "TRON",
		Asset:      "USDT",
		Address:    adminStoreWalletReadTestAddress,
		Status:     "ACTIVE",
		CreatedAt:  time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID（store_id / wallet_id /
// merchant_id）。
func assertStoreWalletResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "store_id", "wallet_id", "merchant_id",
		"address_canonical",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

// merchant 存在但无绑定：服务层返回空列表 → 200 + 空 items（绝非 404）。
func TestAdminStoreWalletReadHTTPListEmptyReturns200(t *testing.T) {
	authorization := adminStoreWalletReadTestAuthorization(t)
	reader := &adminStoreWalletReaderFake{page: Page[StoreWallet]{Items: []StoreWallet{}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminStoreWalletReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListStoreWallets(recorder, adminStoreWalletReadListRequest(adminStoreWalletReadTestMerchantNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization ||
		reader.gotMerchantNo != adminStoreWalletReadTestMerchantNo {
		t.Fatalf("reader call mismatch: %#v", reader)
	}

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items      []map[string]any `json:"items"`
			NextCursor string           `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 0 || envelope.Data.NextCursor != "" {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

// merchant 不存在 / 不在范围：服务层返回 ErrNotFound → 404。
func TestAdminStoreWalletReadHTTPListNotFoundReturns404(t *testing.T) {
	authorization := adminStoreWalletReadTestAuthorization(t)
	reader := &adminStoreWalletReaderFake{err: ErrNotFound}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminStoreWalletReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListStoreWallets(recorder, adminStoreWalletReadListRequest(adminStoreWalletReadTestMerchantNo))

	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status=%d want=404 body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls=%d want 1", reader.calls)
	}
}

func TestAdminStoreWalletReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminStoreWalletReadTestAuthorization(t)
	// next_cursor 为 (store_no, wallet_id) keyset 的不透明 base64url 令牌。
	nextCursor := encodeStoreWalletCursor(adminStoreWalletReadTestStoreNo, adminStoreWalletReadTestCursorUUID)
	reader := &adminStoreWalletReaderFake{page: Page[StoreWallet]{
		Items:      []StoreWallet{adminStoreWalletReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminStoreWalletReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListStoreWallets(recorder, adminStoreWalletReadListRequest(adminStoreWalletReadTestMerchantNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotMerchantNo != adminStoreWalletReadTestMerchantNo ||
		reader.gotListOptions.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertStoreWalletResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items      []map[string]any `json:"items"`
			NextCursor string           `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 || envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected data: %#v", envelope)
	}
	// 逐字段校验白名单键存在且内部键缺席。
	item := envelope.Data.Items[0]
	if item["merchant_no"] != adminStoreWalletReadTestMerchantNo ||
		item["store_no"] != adminStoreWalletReadTestStoreNo ||
		item["address"] != adminStoreWalletReadTestAddress ||
		item["status"] != "ACTIVE" {
		t.Fatalf("unexpected item: %#v", item)
	}
}

// TestAdminStoreWalletCursorRoundTrip 断言 (store_no, wallet_id) 经 encode→
// validStoreWalletCursor→decodeStoreWalletCursor 精确 round-trip。
func TestAdminStoreWalletCursorRoundTrip(t *testing.T) {
	token := encodeStoreWalletCursor(adminStoreWalletReadTestStoreNo, adminStoreWalletReadTestCursorUUID)
	if !validStoreWalletCursor(token) {
		t.Fatalf("valid cursor rejected: %q", token)
	}
	cursor, err := decodeStoreWalletCursor(token)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cursor.present || cursor.storeNo != adminStoreWalletReadTestStoreNo ||
		cursor.walletID != adminStoreWalletReadTestCursorUUID {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
}

// 恶意/畸形游标一律判为 ErrInvalidRequest（映射 400），绝不 panic。
func TestAdminStoreWalletCursorRejectsMalformed(t *testing.T) {
	base := func(raw string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(raw))
	}
	cases := []string{
		"",
		"not*base64*",
		base("noseparator"),
		base("."),
		base("s_store0001."), // 缺 wallet_id 段
		base(".018f5a3c-1b2d-7e4f-8a90-0123456789ab"),               // 缺 store_no 段
		base("bad store!.018f5a3c-1b2d-7e4f-8a90-0123456789ab"),     // store_no 段含非法字符
		base("m_merchant0001.018f5a3c-1b2d-7e4f-8a90-0123456789ab"), // store_no 前缀非 s_
		base("s_store0001.not-a-valid-uuid-value-here-000000000"),   // 非法 UUID
		base("s_store0001.018F5A3C-1B2D-7E4F-8A90-0123456789AB"),    // 非规范大写 UUID
	}
	for _, token := range cases {
		if validStoreWalletCursor(token) {
			t.Fatalf("malformed cursor accepted: %q", token)
		}
		if _, err := decodeStoreWalletCursor(token); err == nil {
			t.Fatalf("malformed cursor decoded without error: %q", token)
		}
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminStoreWalletReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminStoreWalletReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreWalletReadTestAuthorization(t)}}
			handler := newAdminStoreWalletReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.ListStoreWallets(recorder, adminStoreWalletReadListRequest(adminStoreWalletReadTestMerchantNo))

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输/路径参数非法时必须先于主体解析和服务层被拒绝。
func TestAdminStoreWalletReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		merchantNo string
		want       int
	}{
		{"wrong method", http.MethodPost, adminStoreWalletReadTestMerchantNo, http.StatusMethodNotAllowed},
		{"invalid merchant_no", http.MethodGet, "not-a-merchant", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminStoreWalletReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreWalletReadTestAuthorization(t)}}
			handler := newAdminStoreWalletReadTestHandler(t, reader, principals)

			request := adminStoreWalletReadListRequest(c.merchantNo)
			request.Method = c.method
			recorder := httptest.NewRecorder()
			handler.ListStoreWallets(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
