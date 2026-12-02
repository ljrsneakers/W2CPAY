package tenant

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// manualReviewReadTestCaseNo 是一个规范的公共审查案引用样例：前缀 case_ 加 32 位
// 小写十六进制（DB 生成 'case_' || replace(id::text,'-','')）。它是端点暴露的
// 公共标识，绝不含任何内部 UUID。
const manualReviewReadTestCaseNo = "case_0123456789abcdef0123456789abcdef"

// manualReviewReadTestAuthorization 授予平台范围的 invoice.read（人工审查案复用
// 发票读权限，无独立权限）。本 helper 在同包的 HTTP 测试与服务测试间共享。
func manualReviewReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionInvoiceRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionInvoiceRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

// manualReviewReadSample 返回一个通过 validManualReviewCase 的 OPEN 态样例
// （无 resolved_at、无 resolution_*）。本 helper 在同包多个测试文件间共享。
func manualReviewReadSample() ManualReviewCase {
	watcherSafe := time.Date(2026, 1, 2, 3, 10, 0, 0, time.UTC)
	return ManualReviewCase{
		CaseNo:                    manualReviewReadTestCaseNo,
		MerchantNo:                "m_merchant0001",
		InvoiceNo:                 "inv_0123456789abcdef",
		ReasonCode:                "overpaid_review",
		Status:                    "OPEN",
		OpenedFromStatus:          "OVERPAID",
		OriginalCancellationValid: false,
		PendingChainWork:          true,
		WatcherSafeAt:             &watcherSafe,
		CreatedAt:                 time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
	}
}

// manualReviewCaseRepositoryFake 是 ManualReviewCaseRepository 的可观测替身：
// 记录服务层派生并传入的授权范围与游标参数，供断言"范围只来自鉴权快照、
// 与 case_no / cursor 无关"。
type manualReviewCaseRepositoryFake struct {
	items     []ManualReviewCase
	single    ManualReviewCase
	err       error
	listCalls int
	getCalls  int
	gotScope  AuthorizationScope
	gotAfter  string
	gotLimit  int
	gotCaseNo string
	gotFilter ManualReviewCaseListFilter
}

func (f *manualReviewCaseRepositoryFake) ListManualReviewCases(
	_ context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
	filter ManualReviewCaseListFilter,
) ([]ManualReviewCase, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotAfter = after
	f.gotLimit = fetchLimit
	f.gotFilter = filter
	return f.items, f.err
}

func (f *manualReviewCaseRepositoryFake) GetManualReviewCase(
	_ context.Context,
	scope AuthorizationScope,
	caseNo string,
) (ManualReviewCase, error) {
	f.getCalls++
	f.gotScope = scope
	f.gotCaseNo = caseNo
	return f.single, f.err
}

func newAdminManualReviewCaseTestService(
	t *testing.T,
	repository ManualReviewCaseRepository,
) *AdminManualReviewCaseService {
	t.Helper()
	service, err := NewAdminManualReviewCaseService(repository)
	if err != nil {
		t.Fatalf("construct manual review case service: %v", err)
	}
	return service
}

// 平台范围列表：服务层从鉴权快照派生 PlatformAllowed 范围、把游标与 limit+1
// 透传给仓储，并按 case_no 生成下一页游标；范围绝不来自查询参数。
func TestAdminManualReviewCaseServiceListDerivesScopeAndPaginates(t *testing.T) {
	first := manualReviewReadSample()
	first.CaseNo = "case_" + strings.Repeat("a", 32)
	second := manualReviewReadSample()
	second.CaseNo = "case_" + strings.Repeat("b", 32)
	overflow := manualReviewReadSample()
	overflow.CaseNo = "case_" + strings.Repeat("c", 32)

	repository := &manualReviewCaseRepositoryFake{
		items: []ManualReviewCase{first, second, overflow},
	}
	service := newAdminManualReviewCaseTestService(t, repository)

	page, err := service.List(
		context.Background(),
		manualReviewReadTestAuthorization(t),
		ListOptions{Limit: 2, After: "case_" + strings.Repeat("0", 32)},
		ManualReviewCaseListFilter{},
	)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.listCalls != 1 {
		t.Fatalf("list calls=%d want 1", repository.listCalls)
	}
	if !repository.gotScope.PlatformAllowed || len(repository.gotScope.MerchantIDs) != 0 {
		t.Fatalf("scope not derived from platform authorization: %#v", repository.gotScope)
	}
	if repository.gotAfter != "case_"+strings.Repeat("0", 32) {
		t.Fatalf("after cursor not forwarded verbatim: %q", repository.gotAfter)
	}
	if repository.gotLimit != 3 {
		t.Fatalf("fetch limit=%d want limit+1=3", repository.gotLimit)
	}
	if len(page.Items) != 2 {
		t.Fatalf("page items=%d want 2", len(page.Items))
	}
	if page.NextCursor != second.CaseNo {
		t.Fatalf("next cursor=%q want %q", page.NextCursor, second.CaseNo)
	}
}

// 服务层把合法过滤器原样透传给仓储；过滤条件绝不参与授权范围计算——范围仍只
// 来自平台鉴权快照。
func TestAdminManualReviewCaseServiceListForwardsFilterToRepository(t *testing.T) {
	repository := &manualReviewCaseRepositoryFake{items: []ManualReviewCase{manualReviewReadSample()}}
	service := newAdminManualReviewCaseTestService(t, repository)

	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	pending := true
	filter := ManualReviewCaseListFilter{
		Status:           "OPEN",
		ReasonCode:       "overpaid_review",
		CreatedFrom:      &from,
		CreatedTo:        &to,
		PendingChainWork: &pending,
	}

	if _, err := service.List(
		context.Background(),
		manualReviewReadTestAuthorization(t),
		ListOptions{},
		filter,
	); err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.listCalls != 1 {
		t.Fatalf("list calls=%d want 1", repository.listCalls)
	}
	got := repository.gotFilter
	if got.Status != "OPEN" || got.ReasonCode != "overpaid_review" ||
		got.CreatedFrom == nil || !got.CreatedFrom.Equal(from) ||
		got.CreatedTo == nil || !got.CreatedTo.Equal(to) ||
		got.PendingChainWork == nil || *got.PendingChainWork != true {
		t.Fatalf("filter not forwarded verbatim: %#v", got)
	}
	if !repository.gotScope.PlatformAllowed || len(repository.gotScope.MerchantIDs) != 0 {
		t.Fatalf("scope not derived from platform authorization: %#v", repository.gotScope)
	}
}

// 非法过滤器在服务层的防御性后置断言处即被拒为 ErrInvalidRequest，且刻意置于
// permissionScope 之前、绝不触达仓储（scope-not-from-query）。
func TestAdminManualReviewCaseServiceListRejectsInvalidFilter(t *testing.T) {
	repository := &manualReviewCaseRepositoryFake{items: []ManualReviewCase{manualReviewReadSample()}}
	service := newAdminManualReviewCaseTestService(t, repository)

	_, err := service.List(
		context.Background(),
		manualReviewReadTestAuthorization(t),
		ListOptions{},
		ManualReviewCaseListFilter{Status: "ARCHIVED"},
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on invalid filter: calls=%d", repository.listCalls)
	}
}

// 单条命中：服务层把 case_no 透传给仓储、范围仍只来自鉴权快照。
func TestAdminManualReviewCaseServiceGetForwardsCaseNoWithScopeFromAuth(t *testing.T) {
	sample := manualReviewReadSample()
	repository := &manualReviewCaseRepositoryFake{single: sample}
	service := newAdminManualReviewCaseTestService(t, repository)

	got, err := service.Get(
		context.Background(),
		manualReviewReadTestAuthorization(t),
		manualReviewReadTestCaseNo,
	)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if repository.getCalls != 1 || repository.gotCaseNo != manualReviewReadTestCaseNo {
		t.Fatalf("get call mismatch: calls=%d caseNo=%q", repository.getCalls, repository.gotCaseNo)
	}
	if !repository.gotScope.PlatformAllowed {
		t.Fatalf("scope not derived from platform authorization: %#v", repository.gotScope)
	}
	if got.CaseNo != manualReviewReadTestCaseNo {
		t.Fatalf("case_no=%q want %q", got.CaseNo, manualReviewReadTestCaseNo)
	}
}

// 仓储 ErrNotFound（不存在或不在范围内）须原样映射为 ErrNotFound（404）。
func TestAdminManualReviewCaseServiceGetMapsNotFound(t *testing.T) {
	repository := &manualReviewCaseRepositoryFake{err: ErrNotFound}
	service := newAdminManualReviewCaseTestService(t, repository)

	_, err := service.Get(
		context.Background(),
		manualReviewReadTestAuthorization(t),
		manualReviewReadTestCaseNo,
	)
	if err != ErrNotFound {
		t.Fatalf("err=%v want ErrNotFound", err)
	}
}

// 形态非法的 case_no 在进入仓储前即被拒（400），且不触达仓储。
func TestAdminManualReviewCaseServiceGetRejectsMalformedCaseNo(t *testing.T) {
	repository := &manualReviewCaseRepositoryFake{single: manualReviewReadSample()}
	service := newAdminManualReviewCaseTestService(t, repository)

	_, err := service.Get(
		context.Background(),
		manualReviewReadTestAuthorization(t),
		"not-a-case",
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
	if repository.getCalls != 0 {
		t.Fatalf("repository touched on malformed case_no: calls=%d", repository.getCalls)
	}
}

// nil 授权（无有效主体）须拒绝为 ErrForbidden，绝不放行未鉴权读取。
func TestAdminManualReviewCaseServiceRejectsMissingAuthorization(t *testing.T) {
	repository := &manualReviewCaseRepositoryFake{single: manualReviewReadSample()}
	service := newAdminManualReviewCaseTestService(t, repository)

	if _, err := service.Get(context.Background(), nil, manualReviewReadTestCaseNo); err != ErrForbidden {
		t.Fatalf("get err=%v want ErrForbidden", err)
	}
	if _, err := service.List(context.Background(), nil, ListOptions{}, ManualReviewCaseListFilter{}); err != ErrForbidden {
		t.Fatalf("list err=%v want ErrForbidden", err)
	}
	if repository.getCalls != 0 || repository.listCalls != 0 {
		t.Fatalf("repository touched without authorization: get=%d list=%d", repository.getCalls, repository.listCalls)
	}
}

func TestValidateCaseNo(t *testing.T) {
	valid := []string{
		manualReviewReadTestCaseNo,
		"case_" + strings.Repeat("0", 32),
		"case_" + strings.Repeat("f", 32),
	}
	for _, value := range valid {
		if !validateCaseNo(value) {
			t.Fatalf("valid case_no rejected: %q", value)
		}
	}
	invalid := []string{
		"",
		"case_",
		"case_" + strings.Repeat("0", 31), // 少一位
		"case_" + strings.Repeat("0", 33), // 多一位
		"caze_" + strings.Repeat("0", 32), // 前缀错误
		"case_" + strings.Repeat("g", 32), // 非十六进制字符
		"case_" + strings.Repeat("A", 32), // 大写不在小写十六进制字母表内
		strings.Repeat("0", 32),           // 缺前缀
	}
	for _, value := range invalid {
		if validateCaseNo(value) {
			t.Fatalf("invalid case_no accepted: %q", value)
		}
	}
}

// validManualReviewCase 只断言 DB 约束背书的不变量；合法但少见的数据不得误判。
func TestValidManualReviewCase(t *testing.T) {
	if !validManualReviewCase(manualReviewReadSample()) {
		t.Fatalf("legitimate OPEN case rejected")
	}

	resolved := manualReviewReadSample()
	resolved.Status = "RESOLVED"
	resolvedAt := resolved.CreatedAt.Add(time.Hour)
	resolved.ResolvedAt = &resolvedAt
	resolved.ResolutionType = "operator_confirmed"
	resolved.ResolutionCode = "confirmed_full"
	resolved.ResolutionReason = "settled after manual verification"
	if !validManualReviewCase(resolved) {
		t.Fatalf("legitimate RESOLVED case rejected")
	}

	// 终态却缺 resolved_at —— 违反 ck_manual_review_cases_resolution，应判 false。
	terminalNoTime := resolved
	terminalNoTime.ResolvedAt = nil
	if validManualReviewCase(terminalNoTime) {
		t.Fatalf("RESOLVED without resolved_at accepted")
	}

	// 非终态却带 resolved_at —— 同样违反 DB 约束，应判 false。
	openWithTime := manualReviewReadSample()
	openWithTime.ResolvedAt = &resolvedAt
	if validManualReviewCase(openWithTime) {
		t.Fatalf("OPEN with resolved_at accepted")
	}

	// 未知状态应判 false。
	badStatus := manualReviewReadSample()
	badStatus.Status = "ARCHIVED"
	if validManualReviewCase(badStatus) {
		t.Fatalf("unknown status accepted")
	}
}
