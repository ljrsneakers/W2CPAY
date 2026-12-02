package tenant

import (
	"context"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读人工审查案批量导出：以 NDJSON 流式返回运营方在 invoice.read 授权范围内可见的
// 全部人工审查案（case_no 升序），供运营 triage 全量盘点 / 合规留痕 / 离线归档一次性
// 拉取完整数据集。与既有分页列表端点（AdminManualReviewCaseService.List）的差异在于服务端
// 在只读池上做 keyset 分批循环直至耗尽，边流式输出边推进游标，并施加硬性安全上界
// （单次导出最多 maxExportRows 行 + 调用方提供的操作超时）。
//
// 复用与只读列表端点完全一致的字段白名单——ManualReviewCase 类型本身即白名单（结构体
// 根本不含任何内部 UUID：id / merchant_id / store_id / invoice_id / transaction_id /
// assigned_user_id，也不含 risk_snapshot），故导出与已上线的人工审查列表端点泄漏面字面
// 同构、零新暴露。授权范围只从已鉴权的 Authorization 快照推导（permissionScope +
// invoice.read），查询参数绝不参与范围计算（scope-not-from-query）。**直接复用既有
// ManualReviewCaseRepository.ListManualReviewCases**（其 keyset 分批原语已是天然的批量
// 取数接口），绝不新增权限、迁移、SQL 或仓储方法，绝不触碰资金路径——纯 SELECT。批量
// 分批 / 硬上界常量（exportBatchSize / maxExportRows / maxExportBatchSize）与发票 / 支付
// 意图 / 审计导出共用同一份定义，四条导出路径的分批 / 上界语义完全一致。
//
// keyset 游标是单列 case_no 升序字符串（见 listManualReviewCasesSQL：
// `$3::text = '' OR mrc.case_no > $3::text ... ORDER BY mrc.case_no`），case_no 本身即
// 游标，无需不透明游标编解码——与发票导出（invoice_no 单列游标）结构一致，比审计导出
// （(created_at, id) 复合游标）更简单。

// AdminManualReviewExporter 是流式导出 HTTP 处理器所依赖的窄边界。emit 对每条审查案
// 回调一次；实现负责在授权范围内按 keyset 分批循环并施加硬上界。filter 是可选的服务端
// 过滤条件（零值=不过滤=导出全量），只能收窄结果、绝不参与授权范围计算
// （scope-not-from-query）。返回非 nil error 表示在到达 emit 前（如授权失败 / 非法过滤）
// 或流式过程中失败——处理器据 emit 是否已被调用来决定映射为 HTTP 错误码，还是中断连接。
type AdminManualReviewExporter interface {
	Export(
		ctx context.Context,
		authorization *auth.Authorization,
		filter ManualReviewCaseListFilter,
		emit func(ManualReviewCase) error,
	) error
}

// AdminManualReviewExportService 从 Authorization 精确提取一个 invoice.read 权限范围，
// 随后在只读人工审查仓储上做 keyset 分批循环（case_no 升序、严格前进），边取边通过 emit
// 流式输出，直至耗尽或触及硬上界。调用方自行拥有 context 截止时间；本服务从不新建或延长
// 它。它复用既有 ManualReviewCaseRepository，无需新增仓储方法或 SQL。
type AdminManualReviewExportService struct {
	repository ManualReviewCaseRepository
	batchSize  int
	maxRows    int
}

func NewAdminManualReviewExportService(
	repository ManualReviewCaseRepository,
) (*AdminManualReviewExportService, error) {
	return newAdminManualReviewExportService(
		repository,
		exportBatchSize,
		maxExportRows,
	)
}

// newAdminManualReviewExportService 是包内测试缝隙：测试可注入较小的 batchSize / maxRows
// 以验证分批循环与硬上界，无需生成 5 万行。生产构造器固定用共享常量。
func newAdminManualReviewExportService(
	repository ManualReviewCaseRepository,
	batchSize int,
	maxRows int,
) (*AdminManualReviewExportService, error) {
	if isNilDependency(repository) ||
		batchSize < 1 ||
		batchSize > maxExportBatchSize ||
		maxRows < 1 {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminManualReviewExportService{
		repository: repository,
		batchSize:  batchSize,
		maxRows:    maxRows,
	}, nil
}

// Export 在 invoice.read 授权范围内以 keyset（case_no 升序、严格前进）分批流式导出人工
// 审查案（可选经 filter 收窄）。授权失败在任何 emit 之前返回 ErrForbidden、非法过滤返回
// ErrInvalidRequest，便于处理器在写出响应头前映射为 403 / 400。触及 maxRows 硬上界时干净
// 停止（不报错）。
func (service *AdminManualReviewExportService) Export(
	ctx context.Context,
	authorization *auth.Authorization,
	filter ManualReviewCaseListFilter,
	emit func(ManualReviewCase) error,
) error {
	if service == nil || isNilDependency(service.repository) {
		return ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return err
	}
	if emit == nil {
		return ErrUnavailable
	}
	// 防御性后置断言：过滤器在 HTTP 层已解析校验，这里在进入 keyset 分批循环前再做一次
	// 纵深校验，非法过滤（非枚举 status / 越界 reason_code / 逆序区间）一律映射为 400，
	// 绝不下探仓储。刻意置于 permissionScope 之前——过滤条件绝不参与授权范围计算
	// （scope-not-from-query）。
	if !validManualReviewCaseListFilter(filter) {
		return ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return err
	}

	emitted := 0
	after := "" // 空串=从最小 case_no 起（SQL `$3::text = '' OR case_no > $3` 恒真分支）
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := service.maxRows - emitted
		if remaining <= 0 {
			// 已达硬上界：干净停止（不报错、不写尾部元数据行）。
			return nil
		}
		fetch := service.batchSize
		if remaining < fetch {
			fetch = remaining
		}
		// 把调用方过滤器透传给每个 keyset 批次：零值过滤器在 SQL 中等价于全部恒真谓词，
		// 故不带过滤参数的导出行为与引入过滤前逐字一致（全量归档）；带过滤参数时导出被
		// 收窄为满足条件的子集（如"某时间窗内全部 OPEN 且仍等链上确认的审查案"），供运营
		// triage / 合规调查取证。过滤只作用于 WHERE 谓词，不改 keyset 排序 / 游标推进 /
		// 硬上界语义。
		rows, err := service.repository.ListManualReviewCases(
			ctx,
			scope,
			after,
			fetch,
			filter,
		)
		if err != nil {
			return normalizeRepositoryError(ctx, err)
		}
		for index := range rows {
			if !validManualReviewCase(rows[index]) {
				return ErrUnavailable
			}
			if err := emit(rows[index]); err != nil {
				return err
			}
			emitted++
		}
		if len(rows) < fetch {
			// 本批不足请求量：已耗尽，干净停止。
			return nil
		}
		next := rows[len(rows)-1].CaseNo
		// 严格前进守卫：case_no 升序且唯一，不前进即异常仓储——以硬失败兜底，避免无界
		// 循环 / 重复输出。首轮 after=="" 时任何合法 case_no 均 > ""，守卫自然放行。
		if next <= after {
			return ErrUnavailable
		}
		after = next
	}
}

var _ AdminManualReviewExporter = (*AdminManualReviewExportService)(nil)
