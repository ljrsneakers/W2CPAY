package tenant

import (
	"context"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读审计日志批量导出：以 NDJSON 流式返回运营方在 audit.read 授权范围内可见的全部
// 审计日志（最新在前），供合规留痕 / SIEM 摄取 / 离线归档一次性拉取完整数据集。与既有
// 分页列表端点的差异在于服务端在只读池上做 keyset 分批循环直至耗尽，边流式输出边推进
// 不透明游标，并施加硬性安全上界（单次导出最多 maxExportRows 行 + 调用方提供的操作
// 超时）。
//
// 复用与只读列表端点完全一致的字段白名单——AuditLog 类型本身即白名单（见其类型注释：
// 排除全部内部 UUID / old_data / new_data / ip_address / user_agent / request_id /
// prev_hash / entry_hash），故导出与已上线的审计列表端点泄漏面字面同构、零新暴露。
// 授权范围只从已鉴权的 Authorization 快照推导（permissionScope + audit.read），查询
// 参数绝不参与范围计算。**直接复用既有 AuditRepository**（listAuditLogsSQL 的 keyset
// 分批原语已是天然的批量取数接口），绝不新增权限、迁移或 SQL，绝不触碰资金路径——纯
// SELECT。批量分批 / 硬上界常量（exportBatchSize / maxExportRows / maxExportBatchSize）
// 与支付意图、发票导出共用同一份定义，三条导出路径的分批 / 上界语义完全一致。

// AdminAuditExporter 是流式导出 HTTP 处理器所依赖的窄边界。emit 对每条审计日志回调
// 一次；实现负责在授权范围内按 keyset 分批循环并施加硬上界。filter 是可选的服务端
// 过滤条件（零值=不过滤=导出全量），只能收窄结果、绝不参与授权范围计算
// （scope-not-from-query）。返回非 nil error 表示在到达 emit 前（如授权失败 / 非法
// 过滤）或流式过程中失败——处理器据 emit 是否已被调用来决定映射为 HTTP 错误码，还是
// 中断连接。
type AdminAuditExporter interface {
	Export(
		ctx context.Context,
		authorization *auth.Authorization,
		filter AuditListFilter,
		emit func(AuditLog) error,
	) error
}

// AdminAuditExportService 从 Authorization 精确提取一个 audit.read 权限范围，随后在
// 只读审计仓储上做 keyset 分批循环（不透明游标 (created_at, id) DESC、严格前进），边取
// 边通过 emit 流式输出，直至耗尽或触及硬上界。调用方自行拥有 context 截止时间；本服务
// 从不新建或延长它。它复用既有 AuditRepository，无需新增仓储方法或 SQL。
type AdminAuditExportService struct {
	repository AuditRepository
	batchSize  int
	maxRows    int
}

func NewAdminAuditExportService(
	repository AuditRepository,
) (*AdminAuditExportService, error) {
	return newAdminAuditExportService(repository, exportBatchSize, maxExportRows)
}

// newAdminAuditExportService 是包内测试缝隙：测试可注入较小的 batchSize / maxRows 以
// 验证分批循环与硬上界，无需生成 5 万行。生产构造器固定用共享常量。
func newAdminAuditExportService(
	repository AuditRepository,
	batchSize int,
	maxRows int,
) (*AdminAuditExportService, error) {
	if isNilDependency(repository) ||
		batchSize < 1 ||
		batchSize > maxExportBatchSize ||
		maxRows < 1 {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminAuditExportService{
		repository: repository,
		batchSize:  batchSize,
		maxRows:    maxRows,
	}, nil
}

// Export 在 audit.read 授权范围内以 keyset（(created_at, id) 降序、严格前进）分批流式
// 导出审计日志（可选经 filter 收窄）。授权失败在任何 emit 之前返回 ErrForbidden、非法
// 过滤返回 ErrInvalidRequest，便于处理器在写出响应头前映射为 403 / 400。触及 maxRows
// 硬上界时干净停止（不报错）。
func (service *AdminAuditExportService) Export(
	ctx context.Context,
	authorization *auth.Authorization,
	filter AuditListFilter,
	emit func(AuditLog) error,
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
	// 一次纵深校验，非法过滤（越界文本 / 非枚举 actor_type / 逆序区间）一律映射为 400，
	// 绝不下探仓储。
	if !validAuditListFilter(filter) {
		return ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionAuditRead)
	if err != nil {
		return err
	}

	emitted := 0
	current := auditCursor{} // present=false → 从最新一条开始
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
		// 收窄为满足条件的子集（如"某时间窗内全部 API_KEY 动作"），供合规调查取证。过滤
		// 只作用于 WHERE 谓词，不改 keyset 排序 / 游标推进 / 硬上界语义。
		rows, err := service.repository.ListAuditLogs(ctx, scope, current, fetch, filter)
		if err != nil {
			return normalizeRepositoryError(ctx, err)
		}
		for index := range rows {
			if !validAuditLog(rows[index].entry) {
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
		next, decodeErr := decodeAuditCursor(rows[len(rows)-1].cursor)
		if decodeErr != nil {
			// 仓储产出的游标令牌不可解析（异常仓储）：硬失败兜底。
			return ErrUnavailable
		}
		if current.present && !auditCursorAdvanced(next, current) {
			// keyset 未严格前进（异常仓储）：以硬失败兜底，避免无界循环 / 重复输出。
			return ErrUnavailable
		}
		current = next
	}
}

// auditCursorAdvanced 报告 next 相对 current 是否在 keyset（created_at DESC, id DESC）
// 上严格前进（即取到更旧的位置）。它与 listAuditLogsSQL 的行值比较
// (created_at, id) < (游标 created_at, 游标 id) 语义逐字一致：先比 created_at（微秒
// 精度，与游标编码 / Postgres timestamptz 一致），相等再以 id 的字典序 tiebreak——id
// 为规范小写 UUID（大写形态在 decodeAuditCursor 处已被拒），其字典序与 Postgres uuid
// 比较序一致。
func auditCursorAdvanced(next, current auditCursor) bool {
	if next.createdAt.Before(current.createdAt) {
		return true
	}
	if next.createdAt.After(current.createdAt) {
		return false
	}
	return next.id < current.id
}

var _ AdminAuditExporter = (*AdminAuditExportService)(nil)
