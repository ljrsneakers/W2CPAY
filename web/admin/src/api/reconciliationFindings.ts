import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Payment Reconciliation Finding（支付对账取证发现台账）Admin 只读 API 封装。
// 字段严格对齐后端只读投影：
//   - 路由：GET /api/admin/v1/reconciliation-findings（列表端点，无单对象详情端点，
//     无导出端点）。axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为
//     '/reconciliation-findings'。
//   - 权限：只读 GET（后端服务层断言 setting.read + 平台范围），无任何写 / Step-up。
//   - 游标分页为 DESC（内部 id 降序、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：**无**。后端 HTTP 处理器（internal/tenant/
//     admin_reconciliation_finding_read_http.go）明确「对账发现台账无服务端业务过滤维度」，
//     仅接受标准 limit / cursor 查询参数（validateAdminReadListRequest 白名单）。
//     故本封装只发送 limit / cursor，绝不拼接任何过滤维度。
//
// STAGED 提醒：该端点由迁移 000061（>54，需在不可逆 55-57 cutover 之后才能 apply）
// 与默认关闭的 flag W2CPAY_RECONCILIATION_FINDING_READ_ENABLED 双重门控。在 cutover
// 完成并开启 flag 之前，路由未挂载，调用返回 404。前端据此优雅降级为「尚未启用」空态。
//
// 重要：所有金额 / 原子额字段后端以 PostgreSQL numeric::text 原样输出（十进制文本，
// 不使用科学计数法），以避免浮点精度损失。前端因此必须把这些字段建模为 string，
// 绝不可当作 number 处理（不解析、不做算术、原样展示）。

/**
 * 对账取证发现公共只读投影，逐字段对齐后端传输模型
 * （internal/tenant/admin_reconciliation_finding_read.go 的 ReconciliationFinding，
 * json tag 逐字对齐；并与 migrations/000061 的 jsonb_build_object 键交叉核对一致）。
 *
 * 四个金额字段（prior_received_payment_amount / prior_confirmed_payment_amount /
 * prior_received_amount_atomic / prior_confirmed_amount_atomic）均为十进制文本 string；
 * 时间字段为 RFC3339 字符串，带 omitempty 的为可选。函数已在数据库层排除原始证据
 * jsonb、两个 sha256 指纹与全部内部 UUID，故本模型不含任何内部标识。
 */
export interface ReconciliationFinding {
  /** 公开发现编号（finding_no）。 */
  finding_no: string
  /** 关联发票号（经 INNER JOIN payments.invoices 暴露）。 */
  invoice_no: string
  /** 关联人工审查案号（经 INNER JOIN payments.manual_review_cases 暴露）。 */
  case_no: string
  /**
   * 发现类型：LATE_FINALITY_CONTRADICTION | CANONICAL_REORG_CONFLICT |
   * ADDITIONAL_EXACT_TRANSFER。
   */
  finding_type: string
  /**
   * 原因码（与 finding_type 1:1 绑定）：V29_LATE_FINALITY_CONTRADICTION |
   * V29_CANONICAL_REORG_CONFLICT | V29_ADDITIONAL_EXACT_TRANSFER。
   */
  reason_code: string
  /** paid-outbox 是否可能已逃逸（重复下发风险信号）。 */
  paid_outbox_may_have_escaped: boolean
  /**
   * 发现时刻的先前 paid-outbox 状态：
   * PENDING | FAILED | PROCESSING | PUBLISHED | DEAD。
   */
  prior_paid_outbox_state: string
  /** 先前 paid-outbox 聚合版本（int64，>=1）。 */
  prior_paid_outbox_aggregate_version: number
  /** 先前 paid-outbox 尝试次数（>=0）。 */
  prior_paid_outbox_attempt_count: number
  /** 先前 paid-outbox 可用时间（RFC3339）。 */
  prior_paid_outbox_available_at: string
  /** 先前 paid-outbox 最近错误码；后端 omitempty，无错误时缺省不返回。 */
  prior_paid_outbox_last_error_code?: string
  /** 先前 paid-outbox 发布时间；后端 omitempty，仅 PUBLISHED 态存在。 */
  prior_paid_outbox_published_at?: string
  /** paid-outbox 被取代时间；后端 omitempty，仅非 PUBLISHED 态存在。 */
  paid_outbox_superseded_at?: string
  /** 发现前的发票状态：PAID | MANUAL_REVIEW。 */
  prior_status: string
  /** 先前发票版本（int64，>=1）。 */
  prior_invoice_version: number
  /** 复核发票版本（int64，= prior_invoice_version + 1）。 */
  review_invoice_version: number
  /** 进入终态时间（RFC3339）。 */
  terminal_status_at: string
  /** 先前资金结果：EXACT。 */
  prior_funding_outcome: string
  /** 先前已收款额（numeric::text，string）。 */
  prior_received_payment_amount: string
  /** 先前已确认款额（numeric::text，string）。 */
  prior_confirmed_payment_amount: string
  /** 先前已收原子额（numeric::text，string）。 */
  prior_received_amount_atomic: string
  /** 先前已确认原子额（numeric::text，string）。 */
  prior_confirmed_amount_atomic: string
  /** 先前检测时间（RFC3339）。 */
  prior_detected_at: string
  /** 先前支付时间（RFC3339）。 */
  prior_paid_at: string
  /** 发现时间（RFC3339）。 */
  found_at: string
  /** 创建时间（RFC3339）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[ReconciliationFinding]。 */
export interface ReconciliationFindingPage {
  items: ReconciliationFinding[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端只接受 limit（分页大小）与 cursor（不透明游标），
 * 无任何服务端过滤维度。
 */
export interface ListReconciliationFindingsParams {
  limit?: number
  cursor?: string
}

const RECONCILIATION_FINDINGS_PATH = '/reconciliation-findings'

/**
 * GET /reconciliation-findings —— 游标分页列出对账取证发现台账
 * （DESC 最新优先，游标不透明）。仅发送 limit / cursor，无服务端过滤。
 */
export async function listReconciliationFindings(
  params: ListReconciliationFindingsParams = {},
): Promise<ReconciliationFindingPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<ReconciliationFindingPage>>(
    RECONCILIATION_FINDINGS_PATH,
    { params: query },
  )
  return response.data.data
}
