import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Audit（审计日志）Admin 只读 API 封装。字段严格对齐后端只读投影：
//   - 传输模型：internal/tenant/admin_audit_read.go 的 AuditLog（结构体本身即
//     “非密字段白名单”：内部 UUID、old_data/new_data 前后镜像、ip_address/user_agent、
//     request_id/prev_hash/entry_hash 一律不返回；actor_type 仅暴露 USER/SYSTEM 粒度，
//     绝不回传用户身份）。
//   - 路由：cmd/api/admin_audit_routes.go。审计列表挂在顶层 /audit-logs（不嵌套在
//     merchant/store 之下），且**无详情端点**。
//   - 权限：audit.read。只读 GET，无任何写 / Step-up。
//
// 重要：分页游标 next_cursor 为后端编码的**不透明 base64url 令牌**
//（见 encodeAuditCursor，内部由 (created_at, id) 组成）。前端必须把它当作黑盒字符串，
// 仅在翻页时原样回传，**绝不解析、绝不复用为资源标识**。

/**
 * 审计日志公共只读投影，逐字段对齐后端 tenant.AuditLog（极简白名单）。
 */
export interface AuditLog {
  /** 审计动作（如 merchant.create）。后端不做枚举白名单，随功能演进增长。 */
  action: string
  /** 资源类型（如 MERCHANT）。后端不做枚举白名单。 */
  resource_type: string
  /** 执行者类型，仅 USER | SYSTEM（由 user_id 是否存在派生，不暴露用户身份）。 */
  actor_type: string
  /** 自由文本原因；后端 omitempty，缺省不返回。 */
  reason?: string
  /** 记录时间（RFC3339）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[AuditLog]。 */
export interface AuditLogPage {
  items: AuditLog[]
  /**
   * 为空表示没有更多数据。**不透明 base64url 令牌**：仅供翻页原样回传，
   * 前端不得解析其内部结构。
   */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅支持 limit（1..100，默认 50）与 cursor（不透明令牌）。
 * 结果**最新在前**（ORDER BY created_at DESC）。
 */
export interface ListAuditLogsParams {
  limit?: number
  cursor?: string
}

const AUDIT_LOGS_PATH = '/audit-logs'

/**
 * GET /audit-logs —— 游标分页列出授权范围内的审计日志（最新在前）。
 * cursor 为不透明黑盒令牌，仅原样透传。
 */
export async function listAuditLogs(
  params: ListAuditLogsParams = {},
): Promise<AuditLogPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<AuditLogPage>>(
    AUDIT_LOGS_PATH,
    { params: query },
  )
  return response.data.data
}
