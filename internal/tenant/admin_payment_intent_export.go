package tenant

import (
	"context"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读支付意图（订单）批量导出：以 NDJSON 流式返回运营方在 invoice.read 授权范围内
// 可见的全部支付意图，供对账场景一次性拉取完整数据集。与既有分页列表端点的差异在于
// 服务端在只读池上做 keyset 分批循环直至耗尽，边流式输出边推进游标，并施加硬性安全上界
// （单次导出最多 maxExportRows 行 + 调用方提供的操作超时）。
//
// 复用与只读列表端点完全一致的字段白名单、金额 ::text 精度保真、以及授权范围只从
// 已鉴权的 Authorization 快照推导（permissionScope + invoice.read），查询/路径参数
// 绝不参与范围计算。绝不新增权限、迁移，绝不触碰资金路径 DB 函数——纯 SELECT。

const (
	// exportBatchSize 是单个 keyset 批次的默认行数。每批一条 SELECT，
	// intent.payment_id > $after 保证游标严格前进。
	exportBatchSize = 500

	// maxExportRows 是单次导出的硬性总行数上界。触顶后干净停止（不报错、不写
	// 尾部元数据行），整个响应始终是格式良好的 NDJSON；调用方以“输出行数恰等于
	// maxExportRows”判定发生了截断。此上界连同调用方传入的操作超时，杜绝无界流。
	maxExportRows = 50000
)

// PaymentIntentExportRepository 取回一个受授权范围约束的 keyset 批次。投影与只读
// 列表读者完全一致（同一份白名单、同样排除全部内部 UUID / 指纹 / metadata），
// 范围在同一条 SQL 语句内施加，绝不加载未受约束的行再在应用层过滤。
type PaymentIntentExportRepository interface {
	ExportPaymentIntentBatch(
		ctx context.Context,
		scope AuthorizationScope,
		after string,
		batchSize int,
		filter OrderListFilter,
	) ([]PaymentIntent, error)
}

// AdminPaymentIntentExporter 是流式导出 HTTP 处理器所依赖的窄边界。emit 对每条
// 支付意图回调一次；实现负责在授权范围内按 keyset 分批循环并施加硬上界。返回非 nil
// error 表示在到达 emit 前（如授权失败）或流式过程中失败——处理器据 emit 是否已被
// 调用来决定映射为 HTTP 错误码，还是中断连接。
type AdminPaymentIntentExporter interface {
	Export(
		ctx context.Context,
		authorization *auth.Authorization,
		filter OrderListFilter,
		emit func(PaymentIntent) error,
	) error
}

// AdminPaymentIntentExportService 从 Authorization 精确提取一个 invoice.read 权限
// 范围，随后在只读仓储上做 keyset 分批循环，边取边通过 emit 流式输出，直至耗尽或
// 触及硬上界。调用方自行拥有 context 截止时间；本服务从不新建或延长它。
type AdminPaymentIntentExportService struct {
	repository PaymentIntentExportRepository
	batchSize  int
	maxRows    int
}

func NewAdminPaymentIntentExportService(
	repository PaymentIntentExportRepository,
) (*AdminPaymentIntentExportService, error) {
	return newAdminPaymentIntentExportService(
		repository,
		exportBatchSize,
		maxExportRows,
	)
}

// newAdminPaymentIntentExportService 是包内测试缝隙：测试可注入较小的 batchSize /
// maxRows 以验证分批循环与硬上界，无需生成 5 万行。生产构造器固定用常量。
func newAdminPaymentIntentExportService(
	repository PaymentIntentExportRepository,
	batchSize int,
	maxRows int,
) (*AdminPaymentIntentExportService, error) {
	if isNilDependency(repository) ||
		batchSize < 1 ||
		batchSize > maxExportBatchSize ||
		maxRows < 1 {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminPaymentIntentExportService{
		repository: repository,
		batchSize:  batchSize,
		maxRows:    maxRows,
	}, nil
}

// Export 在 invoice.read 授权范围内以 keyset（payment_id 升序、严格前进）分批流式
// 导出全部支付意图。授权失败在任何 emit 之前返回 ErrForbidden，便于处理器在写出
// 响应头前映射为 403。触及 maxRows 硬上界时干净停止（不报错）。
func (service *AdminPaymentIntentExportService) Export(
	ctx context.Context,
	authorization *auth.Authorization,
	filter OrderListFilter,
	emit func(PaymentIntent) error,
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
	// 防御性后置断言：过滤器在 HTTP 层已解析校验，这里在进入 keyset 分批循环前再做
	// 一次纵深校验，非法过滤（越界状态 / 逆序区间）一律映射为 400，绝不下探仓储。
	if !validOrderListFilter(filter) {
		return ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return err
	}

	emitted := 0
	after := ""
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := service.maxRows - emitted
		if remaining <= 0 {
			// 已达硬上界：干净停止。
			return nil
		}
		fetch := service.batchSize
		if remaining < fetch {
			fetch = remaining
		}
		items, err := service.repository.ExportPaymentIntentBatch(
			ctx,
			scope,
			after,
			fetch,
			filter,
		)
		if err != nil {
			return normalizeRepositoryError(ctx, err)
		}
		for index := range items {
			if !validPaymentIntent(items[index]) {
				return ErrUnavailable
			}
			if err := emit(items[index]); err != nil {
				return err
			}
			emitted++
		}
		if len(items) < fetch {
			// 本批不足请求量：已耗尽，干净停止。
			return nil
		}
		next := items[len(items)-1].PaymentID
		if next <= after {
			// keyset 未前进（异常仓储）：以硬失败兜底，避免无界循环。
			return ErrUnavailable
		}
		after = next
	}
}

var _ AdminPaymentIntentExporter = (*AdminPaymentIntentExportService)(nil)
