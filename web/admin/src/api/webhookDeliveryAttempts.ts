import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Webhook Delivery Attempt（webhook 投递尝试 / attempt 级取证台账）Admin 只读 API 封装。
// 字段严格对齐后端只读投影（internal/tenant/admin_webhook_delivery_attempt_read.go 的
// WebhookDeliveryAttempt，经 SECURITY DEFINER 函数 migrations/000063 curated 投影，并与
// 该函数 jsonb_build_object 的 12 个键逐字段互印）：
//   - 路由：GET /api/admin/v1/webhook-delivery-attempts（列表端点，无单对象详情端点，
//     无导出端点）。axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为
//     '/webhook-delivery-attempts'。
//   - 权限：只读 GET（后端服务层断言 setting.read + 平台范围），无任何写 / Step-up。
//   - 游标分页为 DESC（按内部 id、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：**无**。后端处理器（admin_webhook_delivery_attempt_read_http.go）明确
//     “webhook 投递尝试台账无服务端业务过滤维度”，仅接受标准 limit / cursor 查询参数
//     （validateAdminReadListRequest 白名单）。故本封装只透传 limit / cursor。
//   - STAGED（未活）：本端点由默认关闭的 W2CPAY_WEBHOOK_DELIVERY_ATTEMPT_READ_ENABLED
//     flag 门控，且依赖迁移 000063（schema>54，需 000055-057 cutover 后才 apply）。在
//     开关关闭 / 迁移未落地前，路由未挂载，调用会得到 404 —— 视图层据此优雅降级。
//
// 它是 webhook-deliveries（投递级脊柱，000062）的尝试级下钻：回答“第 N 次尝试连到哪个
// IP、拿到什么 HTTP 状态、因何失败、何时重试”。
//
// 取证字段语义（原样展示、绝不做算术 / Number 转换）：
//   - resolved_ip / remote_ip：该次尝试实际连到的解析 IP / 远端 IP（inet::text，SSRF /
//     DNS 重绑定取证核心），字符串原样展示。
//   - response_body_sha256：响应正文的单向 sha256 摘要（64 位小写十六进制），仅用于判断
//     两次尝试是否拿到相同正文；它是哈希、不是数字，绝不可 Number()。
// 数值语义：attempt_no / response_status / duration_ms 后端均为整型（JSON number，有界
// 计数 / HTTP 状态 / 毫秒耗时），前端建模为 number。本传输模型不含任何内部 UUID、密钥
// 版本、签名、租约或响应正文切片字段（均已在数据库函数层排除）。

/**
 * webhook 投递尝试公共只读投影，逐字段对齐后端传输模型（json tag 一一对应）。
 * 可空字段（response_status / resolved_ip / remote_ip / response_body_sha256 /
 * error_code / duration_ms / completed_at / next_retry_at）后端带 omitempty，缺失时
 * 不返回，故建模为可选。
 */
export interface WebhookDeliveryAttempt {
  /** 父投递公开编号（经 INNER JOIN webhook.deliveries 暴露，whd_...）。 */
  delivery_no: string
  /** 尝试序号（>=1，ck_webhook_attempt_counter 背书）。 */
  attempt_no: number
  /**
   * 尝试结局（ck_webhook_attempt_outcome 背书）：
   * IN_PROGRESS | SUCCEEDED | RETRYABLE_FAILURE | TERMINAL_FAILURE | LEASE_EXPIRED。
   */
  outcome: string
  /** 本次尝试的 HTTP 状态码（[100,599]）；后端 omitempty，无响应时缺省不返回。 */
  response_status?: number
  /** 实际连到的解析 IP（inet::text，SSRF 取证），字符串原样展示；omitempty。 */
  resolved_ip?: string
  /** 实际连到的远端 IP（inet::text），字符串原样展示；omitempty。 */
  remote_ip?: string
  /** 响应正文的 sha256 摘要（64 位小写十六进制），字符串原样展示；omitempty。 */
  response_body_sha256?: string
  /** 分发错误码（varchar(64)）；后端 omitempty，成功时缺省不返回。 */
  error_code?: string
  /** 本次尝试耗时（毫秒，>=0）；后端 omitempty，进行中缺省不返回。 */
  duration_ms?: number
  /** 尝试开始时刻（RFC3339，NOT NULL）。 */
  started_at: string
  /** 尝试完成时刻（RFC3339）；后端 omitempty，进行中缺省不返回。 */
  completed_at?: string
  /** 下一次重试时刻（RFC3339）；后端 omitempty，仅 RETRYABLE_FAILURE 存在。 */
  next_retry_at?: string
}

/** 游标分页页对象，对齐后端 tenant.Page[WebhookDeliveryAttempt]。 */
export interface WebhookDeliveryAttemptPage {
  items: WebhookDeliveryAttempt[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅支持 limit（分页大小）与 cursor（不透明游标），
 * 无任何服务端过滤维度。
 */
export interface ListWebhookDeliveryAttemptsParams {
  limit?: number
  cursor?: string
}

const WEBHOOK_DELIVERY_ATTEMPTS_PATH = '/webhook-delivery-attempts'

/**
 * GET /webhook-delivery-attempts —— 游标分页列出 webhook 投递尝试台账
 * （DESC 最新优先，游标不透明）。仅透传 limit / cursor（后端无过滤维度）。
 */
export async function listWebhookDeliveryAttempts(
  params: ListWebhookDeliveryAttemptsParams = {},
): Promise<WebhookDeliveryAttemptPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<WebhookDeliveryAttemptPage>>(
    WEBHOOK_DELIVERY_ATTEMPTS_PATH,
    { params: query },
  )
  return response.data.data
}
