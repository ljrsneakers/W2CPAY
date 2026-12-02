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
	adminWalletComplianceReadTestMerchantNo = "m_merchant0001"
	adminWalletComplianceReadTestAddress    = "TJRabcdefghijklmnopqrstuvwxyz01234"
	// adminWalletComplianceReadTestCursorUUID 是 wallet.wallet_compliance_checks 内部
	// 主键的规范小写 UUID 样例，仅用于游标 round-trip / 拒绝畸形的单元测试；它绝不
	// 出现在任何响应投影中（游标以不透明 base64url 令牌形式内嵌）。
	adminWalletComplianceReadTestCursorUUID = "018f5a3c-1b2d-7e4f-8a90-0123456789ab"
)

type adminWalletComplianceReaderFake struct {
	page          Page[WalletComplianceCheck]
	err           error
	calls         int
	gotAuth       *auth.Authorization
	gotMerchantNo string
	gotAddress    string
	gotListOpts   ListOptions
	gotFilter     WalletComplianceListFilter
}

func (f *adminWalletComplianceReaderFake) ListComplianceChecks(_ context.Context, a *auth.Authorization, merchantNo string, address string, options ListOptions, filter WalletComplianceListFilter) (Page[WalletComplianceCheck], error) {
	f.calls++
	f.gotAuth = a
	f.gotMerchantNo = merchantNo
	f.gotAddress = address
	f.gotListOpts = options
	f.gotFilter = filter
	return f.page, f.err
}

func newAdminWalletComplianceReadTestHandler(t *testing.T, reader AdminWalletComplianceReader, principals auth.AdminRequestPrincipalProvider) *AdminWalletComplianceReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminWalletComplianceReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct wallet compliance read handler: %v", err)
	}
	return handler
}

// adminWalletComplianceReadTestAuthorization 授予平台范围的 wallet.read（合规检查
// 复用钱包读权限，无独立权限）。
func adminWalletComplianceReadTestAuthorization(t *testing.T) *auth.Authorization {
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

func adminWalletComplianceReadListRequest(merchantNo string, address string) *http.Request {
	// 真实处理器仅通过 r.PathValue 读取路径参数，故请求行固定为合法字符串，再以
	// SetPathValue 显式注入（可能非法的）merchant_no / address；避免含空格或特殊
	// 字符的非法路径参数直接拼进请求行时 httptest.NewRequest 自身 panic。
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/merchants/"+adminWalletComplianceReadTestMerchantNo+"/wallets/"+adminWalletComplianceReadTestAddress+"/compliance-checks?limit=25",
		nil,
	)
	request.SetPathValue("merchant_no", merchantNo)
	request.SetPathValue("address", address)
	return request
}

// adminWalletComplianceReadListRequestWithQuery 构造带自定义查询串（用于过滤/分页
// 参数测试）的列表请求，路径参数固定为合法样例并经 SetPathValue 注入——处理器只从
// r.PathValue 读取路径参数，故查询串才是过滤解析的输入。
func adminWalletComplianceReadListRequestWithQuery(query string) *http.Request {
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/merchants/"+adminWalletComplianceReadTestMerchantNo+"/wallets/"+adminWalletComplianceReadTestAddress+"/compliance-checks?"+query,
		nil,
	)
	request.SetPathValue("merchant_no", adminWalletComplianceReadTestMerchantNo)
	request.SetPathValue("address", adminWalletComplianceReadTestAddress)
	return request
}

func adminWalletComplianceReadSample() WalletComplianceCheck {
	blockNumber := int64(58_000_000)
	return WalletComplianceCheck{
		Address:     adminWalletComplianceReadTestAddress,
		CheckType:   "TETHER_BLACKLIST",
		Result:      "CLEAR",
		Provider:    "tronscan",
		TrustDomain: "chain.tron.mainnet",
		BlockNumber: &blockNumber,
		// block_hash 是合法暴露的链上字段（非内部标识），故样例填真实值以实际
		// 验证它能正确输出；它不在禁泄清单中。
		BlockHash:  "0000000002a1b3c4d5e6f70000000000000000000000000000000000000000ab",
		CheckedAt:  time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
		ValidUntil: time.Date(2026, 1, 3, 3, 4, 0, 0, time.UTC),
		ErrorCode:  "",
		CreatedAt:  time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID、地址派生材料或证据摘要字节。
// "id"（含引号）不会误匹配任何白名单字段名。block_hash 是合法暴露的链上字段，
// 不在禁泄清单中（区别于 evidence_hash 这一被排除的证据摘要 bytea）。
func assertComplianceResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "wallet_id", "evidence_hash", "address_canonical",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminWalletComplianceReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminWalletComplianceReadTestAuthorization(t)
	nextCursor := encodeComplianceCursor(adminWalletComplianceReadTestCursorUUID)
	reader := &adminWalletComplianceReaderFake{page: Page[WalletComplianceCheck]{
		Items:      []WalletComplianceCheck{adminWalletComplianceReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWalletComplianceReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListComplianceChecks(recorder, adminWalletComplianceReadListRequest(adminWalletComplianceReadTestMerchantNo, adminWalletComplianceReadTestAddress))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization ||
		reader.gotMerchantNo != adminWalletComplianceReadTestMerchantNo ||
		reader.gotAddress != adminWalletComplianceReadTestAddress ||
		reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertComplianceResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				Address     string `json:"address"`
				CheckType   string `json:"check_type"`
				Result      string `json:"result"`
				Provider    string `json:"provider"`
				TrustDomain string `json:"trust_domain"`
				BlockNumber int64  `json:"block_number"`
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
	if item.Address != adminWalletComplianceReadTestAddress ||
		item.CheckType != "TETHER_BLACKLIST" || item.Result != "CLEAR" ||
		item.Provider != "tronscan" || item.TrustDomain != "chain.tron.mainnet" ||
		item.BlockNumber != 58_000_000 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 钱包存在但零合规检查 → 空列表 200（HTTP 契约层：fake 返回空页无错误）。父存在
// 但零子项的真实判别在 postgres 仓储层（LEFT JOIN foundParent），由需真库的集成
// 测试覆盖；此处断言处理器对空页的 200 契约。
func TestAdminWalletComplianceReadHTTPListEmptyReturnsOK(t *testing.T) {
	authorization := adminWalletComplianceReadTestAuthorization(t)
	reader := &adminWalletComplianceReaderFake{page: Page[WalletComplianceCheck]{Items: []WalletComplianceCheck{}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWalletComplianceReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListComplianceChecks(recorder, adminWalletComplianceReadListRequest(adminWalletComplianceReadTestMerchantNo, adminWalletComplianceReadTestAddress))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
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

// TestAdminWalletComplianceCursorRoundTrip 断言 check.id 经 encodeComplianceCursor→
// validComplianceCursor→decodeComplianceCursor 精确 round-trip。
func TestAdminWalletComplianceCursorRoundTrip(t *testing.T) {
	token := encodeComplianceCursor(adminWalletComplianceReadTestCursorUUID)
	if !validComplianceCursor(token) {
		t.Fatalf("valid cursor rejected: %q", token)
	}
	cursor, err := decodeComplianceCursor(token)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cursor.present || cursor.id != adminWalletComplianceReadTestCursorUUID {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
}

// 恶意/畸形游标一律判为 ErrInvalidRequest（映射 400），绝不 panic。
func TestAdminWalletComplianceCursorRejectsMalformed(t *testing.T) {
	base := func(raw string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(raw))
	}
	cases := []string{
		"",
		"not*base64*",
		base("noseparator"), // 非 UUID
		base("not-a-valid-uuid-value-here-00000000000"), // 形似但非法 UUID
		base("018F5A3C-1B2D-7E4F-8A90-0123456789AB"),    // 非规范大写 UUID
		strings.Repeat("A", 97),                         // 超过 96 长度上限
	}
	for _, token := range cases {
		if validComplianceCursor(token) {
			t.Fatalf("malformed cursor accepted: %q", token)
		}
		if _, err := decodeComplianceCursor(token); err == nil {
			t.Fatalf("malformed cursor decoded without error: %q", token)
		}
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。未知/越权/歧义的
// merchant_no+address 在仓储层判为 ErrNotFound → 404（与“钱包存在零合规检查→
// 空列表 200”相区分）。
func TestAdminWalletComplianceReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminWalletComplianceReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWalletComplianceReadTestAuthorization(t)}}
			handler := newAdminWalletComplianceReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.ListComplianceChecks(recorder, adminWalletComplianceReadListRequest(adminWalletComplianceReadTestMerchantNo, adminWalletComplianceReadTestAddress))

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
func TestAdminWalletComplianceReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		merchantNo string
		address    string
		want       int
	}{
		{"wrong method", http.MethodPost, adminWalletComplianceReadTestMerchantNo, adminWalletComplianceReadTestAddress, http.StatusMethodNotAllowed},
		{"invalid merchant_no", http.MethodGet, "not-a-merchant", adminWalletComplianceReadTestAddress, http.StatusBadRequest},
		{"invalid address", http.MethodGet, adminWalletComplianceReadTestMerchantNo, "bad address!", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminWalletComplianceReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWalletComplianceReadTestAuthorization(t)}}
			handler := newAdminWalletComplianceReadTestHandler(t, reader, principals)

			request := adminWalletComplianceReadListRequest(c.merchantNo, c.address)
			request.Method = c.method
			recorder := httptest.NewRecorder()
			handler.ListComplianceChecks(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// TestWalletComplianceListFilterZeroAndValidation 覆盖 WalletComplianceListFilter 的
// 零值语义与防御性后置校验：零值不过滤；合法各维度通过；非枚举 / 逆序时间区间一律
// 判非法。
func TestWalletComplianceListFilterZeroAndValidation(t *testing.T) {
	t.Parallel()

	if !(WalletComplianceListFilter{}).IsZero() {
		t.Fatalf("zero-value filter must report IsZero")
	}
	if (WalletComplianceListFilter{Result: "CLEAR"}).IsZero() {
		t.Fatalf("non-zero filter must not report IsZero")
	}
	if !validWalletComplianceListFilter(WalletComplianceListFilter{}) {
		t.Fatalf("zero-value filter must be valid")
	}

	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	valid := WalletComplianceListFilter{
		Result:      "BLACKLISTED",
		CheckType:   "TETHER_BLACKLIST",
		CheckedFrom: &from,
		CheckedTo:   &to,
	}
	if !validWalletComplianceListFilter(valid) {
		t.Fatalf("fully-populated valid filter rejected")
	}
	if valid.IsZero() {
		t.Fatalf("populated filter reported IsZero")
	}

	reversed := to
	before := from
	cases := map[string]WalletComplianceListFilter{
		"result not enum":     {Result: "SUSPICIOUS"},
		"result lowercase":    {Result: "clear"},
		"check_type not enum": {CheckType: "OFAC"},
		"reversed interval":   {CheckedFrom: &reversed, CheckedTo: &before},
		"equal interval ends": {CheckedFrom: &from, CheckedTo: &from},
	}
	for name, filter := range cases {
		filter := filter
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if validWalletComplianceListFilter(filter) {
				t.Fatalf("invalid filter accepted: %#v", filter)
			}
		})
	}
}

// TestAdminWalletComplianceReadHTTPListForwardsFilters 验证列表端点把 URL 查询里的
// 过滤条件精确解析并原样转发给服务层——过滤参数确实作为服务端过滤生效，而非被静默
// 忽略。
func TestAdminWalletComplianceReadHTTPListForwardsFilters(t *testing.T) {
	reader := &adminWalletComplianceReaderFake{page: Page[WalletComplianceCheck]{
		Items: []WalletComplianceCheck{adminWalletComplianceReadSample()},
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{
		Authorization: adminWalletComplianceReadTestAuthorization(t),
	}}
	handler := newAdminWalletComplianceReadTestHandler(t, reader, principals)

	query := "limit=10" +
		"&result=BLACKLISTED" +
		"&check_type=TETHER_BLACKLIST" +
		"&checked_from=2026-01-01T00:00:00Z" +
		"&checked_to=2026-02-01T00:00:00Z"
	recorder := httptest.NewRecorder()
	handler.ListComplianceChecks(recorder, adminWalletComplianceReadListRequestWithQuery(query))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls=%d want 1", reader.calls)
	}
	got := reader.gotFilter
	if got.Result != "BLACKLISTED" || got.CheckType != "TETHER_BLACKLIST" {
		t.Fatalf("filter text fields not forwarded: %#v", got)
	}
	wantFrom := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if got.CheckedFrom == nil || !got.CheckedFrom.Equal(wantFrom) ||
		got.CheckedFrom.Location().String() != "UTC" ||
		got.CheckedTo == nil || !got.CheckedTo.Equal(wantTo) ||
		got.CheckedTo.Location().String() != "UTC" {
		t.Fatalf("filter time window not forwarded: %#v", got)
	}
	if reader.gotListOpts.Limit != 10 {
		t.Fatalf("limit not forwarded: %d", reader.gotListOpts.Limit)
	}
}

// TestAdminWalletComplianceReadHTTPListForwardsZeroFilterByDefault 验证不带任何过滤
// 参数时，服务层收到零值过滤器（行为与引入过滤前完全一致）。
func TestAdminWalletComplianceReadHTTPListForwardsZeroFilterByDefault(t *testing.T) {
	reader := &adminWalletComplianceReaderFake{page: Page[WalletComplianceCheck]{}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{
		Authorization: adminWalletComplianceReadTestAuthorization(t),
	}}
	handler := newAdminWalletComplianceReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListComplianceChecks(recorder, adminWalletComplianceReadListRequestWithQuery("limit=5"))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || !reader.gotFilter.IsZero() {
		t.Fatalf("default request must forward zero filter: calls=%d filter=%#v", reader.calls, reader.gotFilter)
	}
}

// TestAdminWalletComplianceReadHTTPListRejectsInvalidFilters 验证非法过滤参数在传输
// 层即被拒为 400，且绝不触达主体解析或服务层（reader / principals 零调用）——过滤参数
// 不会被静默降级为“不过滤 + 全量返回”。
func TestAdminWalletComplianceReadHTTPListRejectsInvalidFilters(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"result not enum", "result=SUSPICIOUS"},
		{"result lowercase", "result=clear"},
		{"result blank", "result="},
		{"result trailing space", "result=CLEAR%20"},
		{"check_type not enum", "check_type=OFAC"},
		{"check_type blank", "check_type="},
		{"checked_from not rfc3339", "checked_from=2026-01-01"},
		{"checked_to not word", "checked_to=yesterday"},
		{"reversed interval", "checked_from=2026-02-01T00:00:00Z&checked_to=2026-01-01T00:00:00Z"},
		{"equal interval ends", "checked_from=2026-02-01T00:00:00Z&checked_to=2026-02-01T00:00:00Z"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			reader := &adminWalletComplianceReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{
				Authorization: adminWalletComplianceReadTestAuthorization(t),
			}}
			handler := newAdminWalletComplianceReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.ListComplianceChecks(recorder, adminWalletComplianceReadListRequestWithQuery(c.query))

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("invalid filter reached downstream: reader=%d principal=%d", reader.calls, principals.calls)
			}
		})
	}
}

// TestAdminWalletComplianceReadHTTPListRejectsUnknownParams 验证未知查询参数与重复
// 参数一律先于主体解析和服务层被拒为 400——杜绝拼写错误的过滤条件被静默忽略而返回
// 全量。
func TestAdminWalletComplianceReadHTTPListRejectsUnknownParams(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"unknown param", "foo=bar"},
		{"foreign filter param", "status=CLEAR"},
		{"duplicate result", "result=CLEAR&result=BLACKLISTED"},
		{"duplicate check_type", "check_type=TETHER_BLACKLIST&check_type=TETHER_BLACKLIST"},
		{"duplicate limit", "limit=10&limit=20"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			reader := &adminWalletComplianceReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{
				Authorization: adminWalletComplianceReadTestAuthorization(t),
			}}
			handler := newAdminWalletComplianceReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.ListComplianceChecks(recorder, adminWalletComplianceReadListRequestWithQuery(c.query))

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("unknown param reached downstream: reader=%d principal=%d", reader.calls, principals.calls)
			}
		})
	}
}

// walletComplianceRepositoryFake 是 WalletComplianceRepository 的替身，用于以真 service
// 验证过滤不改变 404-vs-空 判别：它按注入的 rows / err 应答，并记录透传下来的 filter。
type walletComplianceRepositoryFake struct {
	rows      []complianceRow
	err       error
	calls     int
	gotFilter WalletComplianceListFilter
}

func (f *walletComplianceRepositoryFake) ListComplianceChecks(_ context.Context, _ AuthorizationScope, _ string, _ string, _ complianceCursor, _ int, filter WalletComplianceListFilter) ([]complianceRow, error) {
	f.calls++
	f.gotFilter = filter
	return f.rows, f.err
}

// TestAdminWalletComplianceServiceFilterPreserves404VsEmpty 用真 service + 仓储替身
// 验证：过滤只作用于结果收窄，绝不改变 404-vs-空 判别。父钱包存在但过滤后零行
// （仓储返回空 items + nil err，等价于 foundParent=true 且 bounded 过滤后为空）仍是
// 空列表（无错误 → HTTP 200）；未知 / 越权 / 歧义钱包（仓储返回 ErrNotFound）无论
// filter 是否非零都保持 404，绝不被过滤掩盖成空列表。同时验证 filter 精确透传到仓储。
func TestAdminWalletComplianceServiceFilterPreserves404VsEmpty(t *testing.T) {
	authorization := adminWalletComplianceReadTestAuthorization(t)
	filter := WalletComplianceListFilter{Result: "BLACKLISTED"}

	t.Run("parent exists filtered empty returns empty page", func(t *testing.T) {
		repo := &walletComplianceRepositoryFake{rows: []complianceRow{}}
		service, err := NewAdminWalletComplianceService(repo)
		if err != nil {
			t.Fatalf("construct service: %v", err)
		}
		page, err := service.ListComplianceChecks(
			context.Background(),
			authorization,
			adminWalletComplianceReadTestMerchantNo,
			adminWalletComplianceReadTestAddress,
			ListOptions{Limit: 25},
			filter,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(page.Items) != 0 || page.NextCursor != "" {
			t.Fatalf("expected empty page, got %#v", page)
		}
		if repo.calls != 1 || repo.gotFilter != filter {
			t.Fatalf("filter not forwarded to repository: %#v", repo)
		}
	})

	t.Run("unknown wallet stays 404 regardless of filter", func(t *testing.T) {
		repo := &walletComplianceRepositoryFake{err: ErrNotFound}
		service, err := NewAdminWalletComplianceService(repo)
		if err != nil {
			t.Fatalf("construct service: %v", err)
		}
		_, err = service.ListComplianceChecks(
			context.Background(),
			authorization,
			adminWalletComplianceReadTestMerchantNo,
			adminWalletComplianceReadTestAddress,
			ListOptions{Limit: 25},
			filter,
		)
		if err != ErrNotFound {
			t.Fatalf("err=%v want ErrNotFound", err)
		}
		if repo.calls != 1 || repo.gotFilter != filter {
			t.Fatalf("filter not forwarded to repository: %#v", repo)
		}
	})
}

// complianceFilterParentOnlyRows 是立即产出一行“父钱包存在但无（过滤后）合规检查”
// LEFT JOIN 占位行、随后耗尽的 postgresRows 假实现：address 非空、item 与 cursor_id
// 为 NULL（encoded / cursorID 保持零值）。它让仓储走 foundParent=true 分支并返回空
// items 且无错误，从而在不构造真实连接池的前提下观测下推给 Query 的参数。
type complianceFilterParentOnlyRows struct {
	done bool
}

func (r *complianceFilterParentOnlyRows) Next() bool {
	if r.done {
		return false
	}
	r.done = true
	return true
}

func (r *complianceFilterParentOnlyRows) Scan(dest ...any) error {
	if len(dest) > 0 {
		if p, ok := dest[0].(*string); ok {
			*p = adminWalletComplianceReadTestAddress
		}
	}
	return nil
}

func (r *complianceFilterParentOnlyRows) Err() error { return nil }
func (r *complianceFilterParentOnlyRows) Close()     {}

// TestPostgresListComplianceChecksBindsFilterArgs 验证仓储把过滤条件按约定的占位符
// 位置（$8..$11）下推给 SQL，且 LIMIT 仍绑 $7、ORDER BY / keyset 不变——即过滤只作为
// 附加谓词，绝不改变分页语义。同时断言四个过滤谓词都位于 bounded CTE 内（keyset 与
// ORDER BY 之间），绝不在外层 SELECT。
func TestPostgresListComplianceChecksBindsFilterArgs(t *testing.T) {
	t.Parallel()

	normalized := strings.Join(strings.Fields(listComplianceChecksSQL), " ")
	for _, fragment := range []string{
		"($8::text = '' OR cc.result = $8::text)",
		"($9::text = '' OR cc.check_type = $9::text)",
		"($10::timestamptz IS NULL OR cc.checked_at >= $10::timestamptz)",
		"($11::timestamptz IS NULL OR cc.checked_at < $11::timestamptz)",
		"ORDER BY cc.id LIMIT $7",
	} {
		if !strings.Contains(normalized, fragment) {
			t.Fatalf("listComplianceChecksSQL missing %q:\n%s", fragment, normalized)
		}
	}
	// 过滤谓词必须落在 bounded CTE 内：位于其 keyset WHERE 之后、ORDER BY 之前，而
	// bounded 的 ORDER BY 又在外层 SELECT（LEFT JOIN bounded）之前。据此断言相对次序。
	keysetIdx := strings.Index(normalized, "$5::boolean OR cc.id > $6::uuid")
	resultIdx := strings.Index(normalized, "cc.result = $8::text")
	boundedOrderIdx := strings.Index(normalized, "ORDER BY cc.id LIMIT $7")
	outerSelectIdx := strings.Index(normalized, "LEFT JOIN bounded ON TRUE")
	if keysetIdx < 0 || resultIdx < 0 || boundedOrderIdx < 0 || outerSelectIdx < 0 ||
		!(keysetIdx < resultIdx && resultIdx < boundedOrderIdx && boundedOrderIdx < outerSelectIdx) {
		t.Fatalf("filter predicates not inside bounded CTE: keyset=%d result=%d boundedOrder=%d outer=%d",
			keysetIdx, resultIdx, boundedOrderIdx, outerSelectIdx)
	}

	scope, err := permissionScope(adminWalletComplianceReadTestAuthorization(t), permissionWalletRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	filter := WalletComplianceListFilter{
		Result:      "BLACKLISTED",
		CheckType:   "TETHER_BLACKLIST",
		CheckedFrom: &from,
		CheckedTo:   &to,
	}

	var gotArgs []any
	var gotSQL string
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = args
			return &complianceFilterParentOnlyRows{}, nil
		},
	}
	repository, err := newPostgresWalletComplianceRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	rows, err := repository.ListComplianceChecks(
		context.Background(),
		scope,
		adminWalletComplianceReadTestMerchantNo,
		adminWalletComplianceReadTestAddress,
		complianceCursor{},
		10,
		filter,
	)
	if err != nil {
		t.Fatalf("ListComplianceChecks: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listComplianceChecksSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 11 {
		t.Fatalf("arg count=%d want 11: %#v", len(gotArgs), gotArgs)
	}
	// $7（args[6]）= fetchLimit，keyset 分页参数不变；$8..$11（args[7..10]）= 过滤参数。
	if gotArgs[6] != 10 {
		t.Fatalf("fetchLimit arg=%v want 10", gotArgs[6])
	}
	if gotArgs[7] != "BLACKLISTED" {
		t.Fatalf("result arg=%v", gotArgs[7])
	}
	if gotArgs[8] != "TETHER_BLACKLIST" {
		t.Fatalf("check_type arg=%v", gotArgs[8])
	}
	gotFrom, ok := gotArgs[9].(*time.Time)
	if !ok || gotFrom == nil || !gotFrom.Equal(from) {
		t.Fatalf("checked_from arg=%v", gotArgs[9])
	}
	gotTo, ok := gotArgs[10].(*time.Time)
	if !ok || gotTo == nil || !gotTo.Equal(to) {
		t.Fatalf("checked_to arg=%v", gotArgs[10])
	}
}

// TestPostgresListComplianceChecksRejectsInvalidFilter 验证仓储层对非法过滤器做纵深
// 兜底：即便绕过 HTTP 校验，非法过滤器也会被 validateRepositoryCommand 判为
// ErrInvalidRequest，绝不发起查询。
func TestPostgresListComplianceChecksRejectsInvalidFilter(t *testing.T) {
	t.Parallel()

	scope, err := permissionScope(adminWalletComplianceReadTestAuthorization(t), permissionWalletRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	stub := &postgresQueryerStub{
		query: func(context.Context, string, ...any) (postgresRows, error) {
			t.Fatalf("query must not run for invalid filter")
			return nil, nil
		},
	}
	repository, err := newPostgresWalletComplianceRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	_, err = repository.ListComplianceChecks(
		context.Background(),
		scope,
		adminWalletComplianceReadTestMerchantNo,
		adminWalletComplianceReadTestAddress,
		complianceCursor{},
		10,
		WalletComplianceListFilter{Result: "NOPE"},
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
}
