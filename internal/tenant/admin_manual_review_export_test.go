package tenant

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// manualReviewExportCase 生成一条通过 validManualReviewCase 的样例，仅覆写 case_no 为
// index 派生的规范形态（case_ + 32 位小写十六进制、零填充定宽）。零填充定宽保证十六进制
// 的字典序与 index 数值序一致，故 dataset 按 index 递增即按 case_no 升序——与仓储 keyset
// (case_no 升序) 语义一致。
func manualReviewExportCase(index int) ManualReviewCase {
	item := manualReviewReadSample()
	item.CaseNo = fmt.Sprintf("case_%032x", index)
	return item
}

func manualReviewExportDataset(count int) []ManualReviewCase {
	dataset := make([]ManualReviewCase, 0, count)
	for index := 1; index <= count; index++ {
		dataset = append(dataset, manualReviewExportCase(index))
	}
	return dataset
}

// manualReviewExportRepositoryFake 是 keyset 感知的仓储替身：持有一份按 case_no 升序的
// 数据集，按 after（排他游标）与 fetchLimit 切片返回，精确复刻既有 keyset 分批语义，
// 使服务层的分批循环、游标推进、硬上界得以在不生成海量行的前提下被验证。
type manualReviewExportRepositoryFake struct {
	dataset    []ManualReviewCase
	err        error
	listCalls  int
	gotScope   AuthorizationScope
	gotFilter  ManualReviewCaseListFilter
	fetchSizes []int
	afters     []string
}

func (fake *manualReviewExportRepositoryFake) ListManualReviewCases(
	_ context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
	filter ManualReviewCaseListFilter,
) ([]ManualReviewCase, error) {
	fake.listCalls++
	fake.gotScope = scope
	fake.gotFilter = filter
	fake.fetchSizes = append(fake.fetchSizes, fetchLimit)
	fake.afters = append(fake.afters, after)
	if fake.err != nil {
		return nil, fake.err
	}
	out := make([]ManualReviewCase, 0, fetchLimit)
	for _, item := range fake.dataset {
		if after != "" && item.CaseNo <= after {
			continue
		}
		out = append(out, item)
		if len(out) == fetchLimit {
			break
		}
	}
	return out, nil
}

func (fake *manualReviewExportRepositoryFake) GetManualReviewCase(
	_ context.Context,
	_ AuthorizationScope,
	_ string,
) (ManualReviewCase, error) {
	return ManualReviewCase{}, ErrNotFound
}

// manualReviewExportNonAdvancingRepositoryFake 是一个异常仓储替身：无视 after 恒返回同一
// 批满量结果（len == fetchLimit），模拟游标不前进的故障。服务层的严格前进守卫应在第二
// 批检测到 next <= after 并以 ErrUnavailable 硬失败，避免无界循环 / 重复输出。
type manualReviewExportNonAdvancingRepositoryFake struct {
	rows      []ManualReviewCase
	listCalls int
}

func (fake *manualReviewExportNonAdvancingRepositoryFake) ListManualReviewCases(
	_ context.Context,
	_ AuthorizationScope,
	_ string,
	_ int,
	_ ManualReviewCaseListFilter,
) ([]ManualReviewCase, error) {
	fake.listCalls++
	return fake.rows, nil
}

func (fake *manualReviewExportNonAdvancingRepositoryFake) GetManualReviewCase(
	_ context.Context,
	_ AuthorizationScope,
	_ string,
) (ManualReviewCase, error) {
	return ManualReviewCase{}, ErrNotFound
}

func collectManualReviewExport(
	t *testing.T,
	service *AdminManualReviewExportService,
	filter ManualReviewCaseListFilter,
) ([]ManualReviewCase, error) {
	t.Helper()
	authorization := manualReviewReadTestAuthorization(t)
	emitted := make([]ManualReviewCase, 0)
	err := service.Export(
		context.Background(),
		authorization,
		filter,
		func(item ManualReviewCase) error {
			emitted = append(emitted, item)
			return nil
		},
	)
	return emitted, err
}

// 分批循环耗尽：数据集非批量整数倍，末批不足量即干净停止（不再多取一次空批）。
func TestAdminManualReviewExportServiceStreamsUntilExhausted(t *testing.T) {
	repository := &manualReviewExportRepositoryFake{dataset: manualReviewExportDataset(6)}
	service, err := newAdminManualReviewExportService(repository, 4, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted, err := collectManualReviewExport(t, service, ManualReviewCaseListFilter{})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if len(emitted) != 6 {
		t.Fatalf("emitted=%d want 6", len(emitted))
	}
	if repository.listCalls != 2 {
		t.Fatalf("listCalls=%d want 2 (4 then 2<4 stops)", repository.listCalls)
	}
	// 游标严格前进：第二批的 after 是第一批末项 case_no。
	if repository.afters[0] != "" ||
		repository.afters[1] != emitted[3].CaseNo {
		t.Fatalf("cursor progression mismatch: %#v", repository.afters)
	}
	for index := range emitted {
		want := manualReviewExportCase(index + 1).CaseNo
		if emitted[index].CaseNo != want {
			t.Fatalf("row %d case_no=%q want %q", index, emitted[index].CaseNo, want)
		}
	}
}

// 数据集恰为批量整数倍：需额外一次空批才能确认耗尽（keyset 分批的固有语义）。
func TestAdminManualReviewExportServiceExactMultipleTakesEmptyFinalBatch(t *testing.T) {
	repository := &manualReviewExportRepositoryFake{dataset: manualReviewExportDataset(8)}
	service, err := newAdminManualReviewExportService(repository, 4, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted, err := collectManualReviewExport(t, service, ManualReviewCaseListFilter{})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if len(emitted) != 8 {
		t.Fatalf("emitted=%d want 8", len(emitted))
	}
	if repository.listCalls != 3 {
		t.Fatalf("listCalls=%d want 3 (4,4, then empty)", repository.listCalls)
	}
}

// 触及 maxRows 硬上界：干净停止（不报错），且末批 fetch 被收窄为剩余额度，绝不越界多取。
func TestAdminManualReviewExportServiceStopsAtMaxRows(t *testing.T) {
	repository := &manualReviewExportRepositoryFake{dataset: manualReviewExportDataset(12)}
	service, err := newAdminManualReviewExportService(repository, 4, 10)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted, err := collectManualReviewExport(t, service, ManualReviewCaseListFilter{})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if len(emitted) != 10 {
		t.Fatalf("emitted=%d want 10 (hard cap)", len(emitted))
	}
	if repository.listCalls != 3 {
		t.Fatalf("listCalls=%d want 3", repository.listCalls)
	}
	// 末批剩余额度 = 10 - 8 = 2 < batchSize，fetch 须被收窄为 2。
	wantFetch := []int{4, 4, 2}
	if len(repository.fetchSizes) != len(wantFetch) {
		t.Fatalf("fetchSizes=%#v want %#v", repository.fetchSizes, wantFetch)
	}
	for index := range wantFetch {
		if repository.fetchSizes[index] != wantFetch[index] {
			t.Fatalf("fetchSizes=%#v want %#v", repository.fetchSizes, wantFetch)
		}
	}
}

// 严格前进守卫：仓储游标不前进（恒返回同一满量批）时，服务在第二批以 ErrUnavailable
// 硬失败，避免无界循环 / 重复输出。
func TestAdminManualReviewExportServiceFailsClosedOnNonAdvancingCursor(t *testing.T) {
	repository := &manualReviewExportNonAdvancingRepositoryFake{
		rows: []ManualReviewCase{manualReviewExportCase(1), manualReviewExportCase(2)},
	}
	service, err := newAdminManualReviewExportService(repository, 2, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	emitted, err := collectManualReviewExport(t, service, ManualReviewCaseListFilter{})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err=%v want ErrUnavailable", err)
	}
	if repository.listCalls != 2 {
		t.Fatalf("listCalls=%d want 2", repository.listCalls)
	}
	if len(emitted) != 4 {
		t.Fatalf("emitted=%d want 4 (two batches before guard trips)", len(emitted))
	}
}

// 非法过滤器在授权与仓储之前被拒为 ErrInvalidRequest，绝不下探仓储（listCalls==0）。
func TestAdminManualReviewExportServiceRejectsInvalidFilterBeforeRepository(t *testing.T) {
	repository := &manualReviewExportRepositoryFake{dataset: manualReviewExportDataset(4)}
	service, err := newAdminManualReviewExportService(repository, 4, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	from := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		filter ManualReviewCaseListFilter
	}{
		{"status not enum", ManualReviewCaseListFilter{Status: "BOGUS"}},
		{"reason_code too long", ManualReviewCaseListFilter{ReasonCode: string(make([]byte, 65))}},
		{"reversed interval", ManualReviewCaseListFilter{CreatedFrom: &from, CreatedTo: &to}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repository.listCalls = 0
			_, err := collectManualReviewExport(t, service, c.filter)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err=%v want ErrInvalidRequest", err)
			}
			if repository.listCalls != 0 {
				t.Fatalf("invalid filter reached repository: listCalls=%d", repository.listCalls)
			}
		})
	}
}

// 合法过滤器原样透传给每个 keyset 批次（授权范围只来自鉴权快照，与过滤无关）。
func TestAdminManualReviewExportServiceForwardsFilterToRepository(t *testing.T) {
	repository := &manualReviewExportRepositoryFake{dataset: manualReviewExportDataset(2)}
	service, err := newAdminManualReviewExportService(repository, 4, 100)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	pending := true
	filter := ManualReviewCaseListFilter{
		Status:           "OPEN",
		ReasonCode:       "overpaid_review",
		PendingChainWork: &pending,
	}
	if _, err := collectManualReviewExport(t, service, filter); err != nil {
		t.Fatalf("export: %v", err)
	}
	if repository.gotFilter != filter {
		t.Fatalf("forwarded filter=%#v want %#v", repository.gotFilter, filter)
	}
}

func TestNewAdminManualReviewExportServiceRejectsInvalidConfig(t *testing.T) {
	valid := &manualReviewExportRepositoryFake{}
	cases := []struct {
		name       string
		repository ManualReviewCaseRepository
		batchSize  int
		maxRows    int
	}{
		{"nil repository", nil, exportBatchSize, maxExportRows},
		{"zero batch size", valid, 0, maxExportRows},
		{"batch size above max", valid, maxExportBatchSize + 1, maxExportRows},
		{"zero max rows", valid, exportBatchSize, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			service, err := newAdminManualReviewExportService(c.repository, c.batchSize, c.maxRows)
			if !errors.Is(err, ErrInvalidServiceConfig) || service != nil {
				t.Fatalf("service=%v err=%v", service, err)
			}
		})
	}

	if service, err := NewAdminManualReviewExportService(nil); !errors.Is(
		err,
		ErrInvalidServiceConfig,
	) || service != nil {
		t.Fatalf("nil repository production constructor: service=%v err=%v", service, err)
	}
}
