import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 人工复核案件（Manual Review Case）Admin 只读 API 封装。字段严格对齐后端只读投影。
//   - 全部为只读 GET，无任何写 / 解决 / 取消 / Step-up。
//   - 路由：GET /manual-review-cases（列表，游标分页）与
//     GET /manual-review-cases/{case_no}（详情）。baseURL 为 /api/admin/v1，
//     故此处路径常量为 '/manual-review-cases'。
//   - 权限：invoice.read（服务端强制，前端除既有鉴权管道外无需额外处理）。
//   - 服务端过滤：limit / cursor / status / reason_code / created_from /
//     created_to / pending_chain_work（详见 ListManualReviewCasesParams）。
// 注意：详情端点直接把单个对象作为 data 返回（非分页页对象），
// 形如 { "success": true, "data": { <ManualReviewCase> } }。

/**
 * 人工复核案件公共只读投影，逐字段对齐后端传输模型。
 * 时间字段为 RFC3339 字符串，带 omitempty 的为可选。
 */
export interface ManualReviewCase {
  /** 公开案件编号（形如 case_…），亦为列表游标。 */
  case_no: string
  /** 所属商户编号。 */
  merchant_no: string
  /** 关联发票编号；后端 omitempty，缺省不返回。 */
  invoice_no?: string
  /** 原因码（自由文本，非枚举）。 */
  reason_code: string
  /** OPEN | IN_PROGRESS | RESOLVED | CANCELLED */
  status: string
  /** 开案时的来源状态；后端 omitempty，缺省不返回。 */
  opened_from_status?: string
  /** 原取消是否有效。 */
  original_cancellation_valid: boolean
  /** 是否仍有待链上处理的工作。 */
  pending_chain_work: boolean
  /** watcher 安全时刻（RFC3339）；后端 omitempty，缺省不返回。 */
  watcher_safe_at?: string
  /** 解决类型（自由文本，非枚举）；后端 omitempty，缺省不返回。 */
  resolution_type?: string
  /** 解决码（自由文本，非枚举）；后端 omitempty，缺省不返回。 */
  resolution_code?: string
  /** 解决原因（自由文本）；后端 omitempty，缺省不返回。 */
  resolution_reason?: string
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 解决时间；后端 omitempty，缺省不返回。 */
  resolved_at?: string
}

/** 游标分页页对象，对齐后端 tenant.Page[ManualReviewCase]。 */
export interface ManualReviewCasePage {
  items: ManualReviewCase[]
  /** 为空表示没有更多数据；游标值为上一页最后一条的 case_no。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端支持游标分页（limit / cursor，游标=case_no）
 * 与服务端过滤（status / reason_code / created_from / created_to /
 * pending_chain_work）。
 */
export interface ListManualReviewCasesParams {
  limit?: number
  cursor?: string
  /** OPEN | IN_PROGRESS | RESOLVED | CANCELLED */
  status?: string
  /** 原因码（1..64 字符，非枚举）。 */
  reason_code?: string
  /** 严格 RFC3339（Date.toISOString()）。 */
  created_from?: string
  /** 严格 RFC3339；半开区间 [from, to)。 */
  created_to?: string
  /** 三态；undefined 表示不过滤；true/false 分别过滤。 */
  pending_chain_work?: boolean
}

const MANUAL_REVIEW_CASES_PATH = '/manual-review-cases'

function manualReviewCasePath(caseNo: string): string {
  return `${MANUAL_REVIEW_CASES_PATH}/${encodeURIComponent(caseNo)}`
}

/**
 * GET /manual-review-cases —— 游标分页列出授权范围内的人工复核案件
 * （游标=case_no），支持服务端过滤。
 */
export async function listManualReviewCases(
  params: ListManualReviewCasesParams = {},
): Promise<ManualReviewCasePage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  if (params.status) {
    query.status = params.status
  }
  if (params.reason_code) {
    query.reason_code = params.reason_code
  }
  if (params.created_from) {
    query.created_from = params.created_from
  }
  if (params.created_to) {
    query.created_to = params.created_to
  }
  if (params.pending_chain_work != null) {
    query.pending_chain_work = params.pending_chain_work ? 'true' : 'false'
  }
  const response = await apiClient.get<AdminEnvelope<ManualReviewCasePage>>(
    MANUAL_REVIEW_CASES_PATH,
    { params: query },
  )
  return response.data.data
}

/** GET /manual-review-cases/{case_no} —— 获取单个人工复核案件详情。 */
export async function getManualReviewCase(
  caseNo: string,
): Promise<ManualReviewCase> {
  const response = await apiClient.get<AdminEnvelope<ManualReviewCase>>(
    manualReviewCasePath(caseNo),
  )
  return response.data.data
}
