package tenant

import (
	"context"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读全局汇率报价台账批量导出：以 NDJSON 流式返回运营方在平台范围 setting.read 授权下
// 可见的全部报价快照（最新在前），供定价审计 / 对账 / 离线归档一次性拉取完整数据集。与
// 既有分页列表端点的差异在于服务端在只读池上做 keyset 分批循环直至耗尽，边流式输出边
// 推进不透明游标（内部 id DESC），并施加硬性安全上界（单次导出最多 maxExportRows 行 +
// 调用方提供的操作超时）。
//
// 复用与只读列表端点完全一致的字段白名单——RateQuote 类型本身即白名单（见其类型注释：
// 排除全部内部 UUID 与 source_rates jsonb 原始来源汇率载荷），故导出与已上线的报价台账
// 列表端点泄漏面字面同构、零新暴露。授权范围只从已鉴权的 Authorization 快照推导
// （permissionScope + setting.read + 平台范围断言），查询参数绝不参与范围计算。**直接
// 复用既有 RateQuoteRepository**（listRateQuotesSQL 的 keyset 分批原语已是天然的批量取数
// 接口），绝不新增权限、迁移或 SQL，绝不触碰资金路径——纯 SELECT。批量分批 / 硬上界常量
// （exportBatchSize / maxExportRows / maxExportBatchSize）与支付意图、发票、审计导出共用
// 同一份定义，各条导出路径的分批 / 上界语义完全一致。

// AdminRateQuoteExporter 是流式导出 HTTP 处理器所依赖的窄边界。emit 对每条报价回调一次；
// 实现负责在授权范围内按 keyset 分批循环并施加硬上界。filter 是可选的服务端过滤条件
// （零值=不过滤=导出全量），只能收窄结果、绝不参与授权范围计算（scope-not-from-query）。
// 返回非 nil error 表示在到达 emit 前（如授权失败 / 非法过滤）或流式过程中失败——处理器
// 据 emit 是否已被调用来决定映射为 HTTP 错误码，还是中断连接。
type AdminRateQuoteExporter interface {
	Export(
		ctx context.Context,
		authorization *auth.Authorization,
		filter RateQuoteListFilter,
		emit func(RateQuote) error,
	) error
}

// AdminRateQuoteExportService 从 Authorization 精确提取一个 setting.read 权限范围并断言
// 其为平台范围，随后在只读报价仓储上做 keyset 分批循环（不透明游标 id DESC、严格前进），
// 边取边通过 emit 流式输出，直至耗尽或触及硬上界。调用方自行拥有 context 截止时间；本
// 服务从不新建或延长它。它复用既有 RateQuoteRepository，无需新增仓储方法或 SQL。
type AdminRateQuoteExportService struct {
	repository RateQuoteRepository
	batchSize  int
	maxRows    int
}

func NewAdminRateQuoteExportService(
	repository RateQuoteRepository,
) (*AdminRateQuoteExportService, error) {
	return newAdminRateQuoteExportService(repository, exportBatchSize, maxExportRows)
}

// newAdminRateQuoteExportService 是包内测试缝隙：测试可注入较小的 batchSize / maxRows 以
// 验证分批循环与硬上界，无需生成 5 万行。生产构造器固定用共享常量。
func newAdminRateQuoteExportService(
	repository RateQuoteRepository,
	batchSize int,
	maxRows int,
) (*AdminRateQuoteExportService, error) {
	if isNilDependency(repository) ||
		batchSize < 1 ||
		batchSize > maxExportBatchSize ||
		maxRows < 1 {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRateQuoteExportService{
		repository: repository,
		batchSize:  batchSize,
		maxRows:    maxRows,
	}, nil
}

// Export 在平台范围的 setting.read 授权下以 keyset（内部 id 降序、严格前进）分批流式导出
// 报价台账（可选经 filter 收窄）。授权失败在任何 emit 之前返回 ErrForbidden（含仅 merchant
// 范围授予的 fail-closed）、非法过滤返回 ErrInvalidRequest，便于处理器在写出响应头前映射
// 为 403 / 400。触及 maxRows 硬上界时干净停止（不报错）。
func (service *AdminRateQuoteExportService) Export(
	ctx context.Context,
	authorization *auth.Authorization,
	filter RateQuoteListFilter,
	emit func(RateQuote) error,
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
	// 纵深校验，非法过滤（越界文本 / 非规范币种码 / 逆序区间）一律映射为 400，绝不下探仓储。
	if !validRateQuoteListFilter(filter) {
		return ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return err
	}
	// 全局平台观测数据只应由平台范围的 setting.read 读取：对任何仅 merchant 范围的授予
	// fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而导出全站报价
	// 台账。该断言与列表端点 AdminRateQuoteService.List 逐字一致。
	if !scope.PlatformAllowed {
		return ErrForbidden
	}

	emitted := 0
	current := rateQuoteCursor{} // present=false → 从最新一条开始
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
		// 把调用方过滤器透传给每个 keyset 批次：零值过滤器在 SQL 中等价于全部恒真谓词，故
		// 不带过滤参数的导出行为与引入过滤前逐字一致（全量归档）；带过滤参数时导出被收窄为
		// 满足条件的子集（如"某时间窗内某来源产出的全部报价"），供定价审计取证。过滤只作用
		// 于 WHERE 谓词，不改 keyset 排序 / 游标推进 / 硬上界语义。
		rows, err := service.repository.ListRateQuotes(ctx, scope, current, fetch, filter)
		if err != nil {
			return normalizeRepositoryError(ctx, err)
		}
		for index := range rows {
			if !validRateQuote(rows[index].entry) {
				return ErrUnavailable
			}
			if err := emit(rows[index].entry); err != nil {
				return err
			}
			emitted++
		}
		if len(rows) < fetch {
			// 本批不足请求量：已耗尽，干净停止。
			return nil
		}
		next, decodeErr := decodeRateQuoteCursor(rows[len(rows)-1].cursor)
		if decodeErr != nil {
			// 仓储产出的游标令牌不可解析（异常仓储）：硬失败兜底。
			return ErrUnavailable
		}
		if current.present && !rateQuoteCursorAdvanced(next, current) {
			// keyset 未严格前进（异常仓储）：以硬失败兜底，避免无界循环 / 重复输出。
			return ErrUnavailable
		}
		current = next
	}
}

// rateQuoteCursorAdvanced 报告 next 相对 current 是否在 keyset（内部 id DESC）上严格
// 前进（即取到更旧、id 更小的位置）。它与 listRateQuotesSQL 的 quote.id < 游标 id 比较
// 语义逐字一致：id 为规范小写 UUID（大写形态在 decodeRateQuoteCursor 处已被拒），其
// 字典序与 Postgres uuid 比较序一致。
func rateQuoteCursorAdvanced(next, current rateQuoteCursor) bool {
	return next.id < current.id
}

var _ AdminRateQuoteExporter = (*AdminRateQuoteExportService)(nil)
