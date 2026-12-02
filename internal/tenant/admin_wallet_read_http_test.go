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
	adminWalletReadTestMerchantNo = "m_merchant0001"
	adminWalletReadTestAddress    = "TJRabcdefghijklmnopqrstuvwxyz01234"
	// adminWalletReadTestCursorUUID 是 wallet.wallets 内部主键的规范小写 UUID 样例，
	// 仅用于游标 round-trip / 拒绝畸形的单元测试；它绝不出现在任何响应投影中。
	adminWalletReadTestCursorUUID = "018f5a3c-1b2d-7e4f-8a90-0123456789ab"
)

type adminWalletReaderFake struct {
	page           Page[Wallet]
	wallet         Wallet
	err            error
	calls          int
	gotAuth        *auth.Authorization
	gotMerchantNo  string
	gotAddress     string
	gotListOptions ListOptions
}

func (f *adminWalletReaderFake) List(_ context.Context, a *auth.Authorization, merchantNo string, options ListOptions) (Page[Wallet], error) {
	f.calls++
	f.gotAuth = a
	f.gotMerchantNo = merchantNo
	f.gotListOptions = options
	return f.page, f.err
}

func (f *adminWalletReaderFake) Resolve(_ context.Context, a *auth.Authorization, merchantNo string, address string) (Wallet, error) {
	f.calls++
	f.gotAuth = a
	f.gotMerchantNo = merchantNo
	f.gotAddress = address
	return f.wallet, f.err
}

func newAdminWalletReadTestHandler(t *testing.T, reader AdminWalletReader, principals auth.AdminRequestPrincipalProvider) *AdminWalletReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminWalletReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct wallet read handler: %v", err)
	}
	return handler
}

// adminWalletReadTestAuthorization 授予平台范围的 wallet.read。
func adminWalletReadTestAuthorization(t *testing.T) *auth.Authorization {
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

func adminWalletReadListRequest(merchantNo string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/merchants/"+merchantNo+"/wallets?limit=25", nil)
	request.SetPathValue("merchant_no", merchantNo)
	return request
}

func adminWalletReadDetailRequest(merchantNo string, address string) *http.Request {
	// 真实处理器仅通过 r.PathValue 读取路径参数，故请求行固定为合法字符串，
	// 再以 SetPathValue 显式注入（可能非法的）merchant_no / address。若把含空格
	// 或特殊字符的非法 address 直接拼进请求行，httptest.NewRequest 解析请求行时
	// 会自身 panic（malformed HTTP version），反而测不到"非法路径参数在进服务层
	// 前被拒"这一行为。
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/merchants/"+adminWalletReadTestMerchantNo+"/wallets/"+adminWalletReadTestAddress,
		nil,
	)
	request.SetPathValue("merchant_no", merchantNo)
	request.SetPathValue("address", address)
	return request
}

func adminWalletReadSampleWallet() Wallet {
	verified := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return Wallet{
		MerchantNo:          adminWalletReadTestMerchantNo,
		Network:             "TRON",
		Asset:               "USDT",
		Address:             adminWalletReadTestAddress,
		Label:               "primary-desk",
		Priority:            10,
		Status:              "ACTIVE",
		HealthStatus:        "HEALTHY",
		OwnershipStatus:     "VERIFIED",
		OwnershipMethod:     "SIGNATURE",
		ComplianceStatus:    "CLEAR",
		DailyLimit:          "100000.000000000000000000",
		MinimumAmount:       "1.000000000000000000",
		MaximumAmount:       "50000.000000000000000000",
		MaxPendingCount:     1000,
		CurrentPendingCount: 3,
		AssignmentSequence:  42,
		Version:             1,
		OwnershipVerifiedAt: &verified,
		CreatedAt:           time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:           time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID、地址派生材料或内部运维备注。
func assertWalletResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "merchant_id", "chain_asset_id", "wallet_id",
		"address_canonical", "quarantine_reason",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminWalletReadHTTPDetailOmitsInternalIdentifiers(t *testing.T) {
	authorization := adminWalletReadTestAuthorization(t)
	reader := &adminWalletReaderFake{wallet: adminWalletReadSampleWallet()}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWalletReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.GetWallet(recorder, adminWalletReadDetailRequest(adminWalletReadTestMerchantNo, adminWalletReadTestAddress))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotAuth != authorization ||
		reader.gotMerchantNo != adminWalletReadTestMerchantNo ||
		reader.gotAddress != adminWalletReadTestAddress {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertWalletResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			MerchantNo   string `json:"merchant_no"`
			Address      string `json:"address"`
			Status       string `json:"status"`
			HealthStatus string `json:"health_status"`
			DailyLimit   string `json:"daily_limit"`
			Version      int64  `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || envelope.Data.MerchantNo != adminWalletReadTestMerchantNo ||
		envelope.Data.Address != adminWalletReadTestAddress || envelope.Data.Status != "ACTIVE" ||
		envelope.Data.HealthStatus != "HEALTHY" ||
		envelope.Data.DailyLimit != "100000.000000000000000000" || envelope.Data.Version != 1 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

func TestAdminWalletReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminWalletReadTestAuthorization(t)
	// next_cursor 现为 (address, id) keyset 的不透明 base64url 令牌，而非裸 address。
	nextCursor := encodeWalletCursor(adminWalletReadTestAddress, adminWalletReadTestCursorUUID)
	reader := &adminWalletReaderFake{page: Page[Wallet]{
		Items:      []Wallet{adminWalletReadSampleWallet()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWalletReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListWallets(recorder, adminWalletReadListRequest(adminWalletReadTestMerchantNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotMerchantNo != adminWalletReadTestMerchantNo ||
		reader.gotListOptions.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertWalletResponseHasNoInternalLeak(t, recorder.Body.String())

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
}

// TestAdminWalletCursorRoundTrip 断言 (address, id) 经 encode→validWalletCursor→
// decodeWalletCursor 精确 round-trip；镜像审计端点的同名测试。
func TestAdminWalletCursorRoundTrip(t *testing.T) {
	token := encodeWalletCursor(adminWalletReadTestAddress, adminWalletReadTestCursorUUID)
	if !validWalletCursor(token) {
		t.Fatalf("valid cursor rejected: %q", token)
	}
	cursor, err := decodeWalletCursor(token)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cursor.present || cursor.address != adminWalletReadTestAddress ||
		cursor.id != adminWalletReadTestCursorUUID {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
}

// 恶意/畸形游标一律判为 ErrInvalidRequest（映射 400），绝不 panic；镜像审计端点。
func TestAdminWalletCursorRejectsMalformed(t *testing.T) {
	base := func(raw string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(raw))
	}
	cases := []string{
		"",
		"not*base64*",
		base("noseparator"),
		base("."),
		base("TJRabc."),                                           // 缺 id 段
		base(".018f5a3c-1b2d-7e4f-8a90-0123456789ab"),             // 缺 address 段
		base("bad address!.018f5a3c-1b2d-7e4f-8a90-0123456789ab"), // address 段含非法字符
		base("TJRabc.not-a-valid-uuid-value-here-000000000"),      // 非法 UUID
		base("TJRabc.018F5A3C-1B2D-7E4F-8A90-0123456789AB"),       // 非规范大写 UUID
	}
	for _, token := range cases {
		if validWalletCursor(token) {
			t.Fatalf("malformed cursor accepted: %q", token)
		}
		if _, err := decodeWalletCursor(token); err == nil {
			t.Fatalf("malformed cursor decoded without error: %q", token)
		}
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminWalletReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminWalletReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWalletReadTestAuthorization(t)}}
			handler := newAdminWalletReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.GetWallet(recorder, adminWalletReadDetailRequest(adminWalletReadTestMerchantNo, adminWalletReadTestAddress))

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
func TestAdminWalletReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		merchantNo string
		address    string
		want       int
	}{
		{"wrong method", http.MethodPost, adminWalletReadTestMerchantNo, adminWalletReadTestAddress, http.StatusMethodNotAllowed},
		{"invalid merchant_no", http.MethodGet, "not-a-merchant", adminWalletReadTestAddress, http.StatusBadRequest},
		{"invalid address", http.MethodGet, adminWalletReadTestMerchantNo, "bad address!", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminWalletReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWalletReadTestAuthorization(t)}}
			handler := newAdminWalletReadTestHandler(t, reader, principals)

			request := adminWalletReadDetailRequest(c.merchantNo, c.address)
			request.Method = c.method
			recorder := httptest.NewRecorder()
			handler.GetWallet(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
