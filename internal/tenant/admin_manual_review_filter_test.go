package tenant

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestManualReviewCaseListFilterZeroAndValidation 覆盖 ManualReviewCaseListFilter 的
// 零值语义与防御性后置校验:零值不过滤;合法各维度通过;非枚举状态 / 越界原因码 /
// 逆序时间区间一律判非法。
func TestManualReviewCaseListFilterZeroAndValidation(t *testing.T) {
	t.Parallel()

	if !(ManualReviewCaseListFilter{}).IsZero() {
		t.Fatalf("zero-value filter must report IsZero")
	}
	if (ManualReviewCaseListFilter{Status: "OPEN"}).IsZero() {
		t.Fatalf("non-zero filter must not report IsZero")
	}
	if !validManualReviewCaseListFilter(ManualReviewCaseListFilter{}) {
		t.Fatalf("zero-value filter must be valid")
	}

	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	pending := true
	valid := ManualReviewCaseListFilter{
		Status:           "IN_PROGRESS",
		ReasonCode:       "overpaid_review",
		CreatedFrom:      &from,
		CreatedTo:        &to,
		PendingChainWork: &pending,
	}
	if !validManualReviewCaseListFilter(valid) {
		t.Fatalf("fully-populated valid filter rejected")
	}
	if valid.IsZero() {
		t.Fatalf("populated filter reported IsZero")
	}

	reversed := to
	before := from
	cases := map[string]ManualReviewCaseListFilter{
		"status not enum":     {Status: "ARCHIVED"},
		"status lowercase":    {Status: "open"},
		"reason too long":     {ReasonCode: strings.Repeat("r", 65)},
		"reason blank":        {ReasonCode: " "},
		"reversed interval":   {CreatedFrom: &reversed, CreatedTo: &before},
		"equal interval ends": {CreatedFrom: &from, CreatedTo: &from},
	}
	for name, filter := range cases {
		filter := filter
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if validManualReviewCaseListFilter(filter) {
				t.Fatalf("invalid filter accepted: %#v", filter)
			}
		})
	}
}

// manualReviewFilterEmptyRows 是一个立即耗尽的 postgresRows 假实现,用于在不构造真实
// 连接池的前提下驱动 ListManualReviewCases 走完查询路径,从而观测下推给 Query 的参数。
type manualReviewFilterEmptyRows struct{}

func (manualReviewFilterEmptyRows) Next() bool        { return false }
func (manualReviewFilterEmptyRows) Scan(...any) error { return nil }
func (manualReviewFilterEmptyRows) Err() error        { return nil }
func (manualReviewFilterEmptyRows) Close()            {}

// TestPostgresListManualReviewCasesBindsFilterArgs 验证仓储把过滤条件按约定的占位符
// 位置($5..$9)下推给 SQL,且 LIMIT 仍绑 $4、ORDER BY / keyset 不变——即过滤只作为附加
// 谓词,绝不改变分页语义。同时断言 SQL 文本含全部五个过滤谓词。
func TestPostgresListManualReviewCasesBindsFilterArgs(t *testing.T) {
	t.Parallel()

	// SQL 文本必含五个过滤谓词与不变的 keyset / LIMIT 绑定。
	normalized := strings.Join(strings.Fields(listManualReviewCasesSQL), " ")
	for _, fragment := range []string{
		"AND ($3::text = '' OR mrc.case_no > $3::text)",
		"($5::text = '' OR mrc.status = $5::text)",
		"($6::text = '' OR mrc.reason_code = $6::text)",
		"($7::timestamptz IS NULL OR mrc.created_at >= $7::timestamptz)",
		"($8::timestamptz IS NULL OR mrc.created_at < $8::timestamptz)",
		"($9::boolean IS NULL OR mrc.pending_chain_work = $9::boolean)",
		"ORDER BY mrc.case_no LIMIT $4",
	} {
		if !strings.Contains(normalized, fragment) {
			t.Fatalf("listManualReviewCasesSQL missing %q:\n%s", fragment, normalized)
		}
	}

	scope, err := permissionScope(manualReviewReadTestAuthorization(t), permissionInvoiceRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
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

	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = args
			return manualReviewFilterEmptyRows{}, nil
		},
	}
	repository, err := newPostgresManualReviewCaseRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	rows, err := repository.ListManualReviewCases(context.Background(), scope, "", 10, filter)
	if err != nil {
		t.Fatalf("ListManualReviewCases: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	// $1..$4（args[0..3]）= 范围 / keyset / LIMIT，保持不变；$5..$9（args[4..8]）= 过滤参数。
	if len(gotArgs) != 9 {
		t.Fatalf("arg count=%d want 9: %#v", len(gotArgs), gotArgs)
	}
	if gotArgs[3] != 10 {
		t.Fatalf("fetchLimit arg=%v want 10", gotArgs[3])
	}
	if gotArgs[4] != "OPEN" {
		t.Fatalf("status arg=%v", gotArgs[4])
	}
	if gotArgs[5] != "overpaid_review" {
		t.Fatalf("reason_code arg=%v", gotArgs[5])
	}
	gotFrom, ok := gotArgs[6].(*time.Time)
	if !ok || gotFrom == nil || !gotFrom.Equal(from) {
		t.Fatalf("created_from arg=%v", gotArgs[6])
	}
	gotTo, ok := gotArgs[7].(*time.Time)
	if !ok || gotTo == nil || !gotTo.Equal(to) {
		t.Fatalf("created_to arg=%v", gotArgs[7])
	}
	gotPending, ok := gotArgs[8].(*bool)
	if !ok || gotPending == nil || *gotPending != true {
		t.Fatalf("pending_chain_work arg=%v", gotArgs[8])
	}
}

// TestPostgresListManualReviewCasesRejectsInvalidFilter 验证仓储层对非法过滤器做
// 纵深兜底:即便绕过 HTTP / 服务层校验,非法过滤器也会被 validateRepositoryCommand
// 判为 ErrInvalidRequest,绝不发起查询。
func TestPostgresListManualReviewCasesRejectsInvalidFilter(t *testing.T) {
	t.Parallel()

	scope, err := permissionScope(manualReviewReadTestAuthorization(t), permissionInvoiceRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	stub := &postgresQueryerStub{
		query: func(context.Context, string, ...any) (postgresRows, error) {
			t.Fatalf("query must not run for invalid filter")
			return nil, nil
		},
	}
	repository, err := newPostgresManualReviewCaseRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	_, err = repository.ListManualReviewCases(
		context.Background(),
		scope,
		"",
		10,
		ManualReviewCaseListFilter{Status: "ARCHIVED"},
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
}
