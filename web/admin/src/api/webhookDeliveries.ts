import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Webhook Delivery（webhook 出站投递取证台账）Admin 只读 API 封装。字段严格对齐后端
// 只读投影（internal/tenant/admin_webhook_delivery_read.go 的 WebhookDelivery，经
// SECURITY DEFINER 函数 migrations/000062 curated 投影）：
//   - 路由：GET /api/admin/v1/webhook-deliveries（列表端点，无单对象详情端点）。
//     axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为 '/webhook-deliveries'。
//   - 权限：只读 GET（后端服务层断言 setting.read + 平台范围），无任何写 / Step-up。
//   - 游标分页为 DESC（按内部 id、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：**无**。后端处理器（admin_webhook_delivery_read_http.go）明确说明
//     “webhook 投递台账无服务端业务过滤维度”，仅接受标准 limit / cursor 查询参数
//     （validateAdminReadListRequest 白名单）。故本封装只透传 limit / cursor。
//   - STAGED（未活）：本端点由默认关闭的 W2CPAY_WEBHOOK_DELIVERY_READ_ENABLED flag
//     门控，且依赖迁移 000062（schema>54，需 000055-057 cutover 后才 apply）。在
//     开关关闭 / 迁移未落地前，路由未挂载，调用会得到 404 —— 视图层据此优雅降级。
//
// 数值语义：last_http_status / attempt_count / invoice_version / endpoint_config_version
// 后端均为整型（JSON number，取值有界的计数 / 版本 / HTTP 状态），前端建模为 number。
// 本传输模型不含任何 numeric::text 十进制文本或内部 id / amount 类字符串字段。

/**
 * webhook 投递公共只读投影，逐字段对齐后端传输模型（json tag 一一对应）。
 * 可空字段（last_http_status / last_error_code / delivered_at）后端带 omitempty，
 * 缺失时不返回，故建模为可选。
 */
export interface WebhookDelivery {
  /** 公开投递编号（delivery_id，whd_...）。 */
  delivery_no: string
  /** 公开事件编号（event_id，evt_...）。 */
  event_no: string
  /** 关联发票号（经 INNER JOIN payments.invoices 暴露）。 */
  invoice_no: string
  /** 事件类型（如 invoice.paid）。 */
  event_type: string
  /** 事件对应的发票版本（>=1）。 */
  invoice_version: number
  /** 投递时快照的 endpoint 配置版本（>=1）。 */
  endpoint_config_version: number
  /** 回调目标 URL（callback_url_snapshot，商户自配、经 SSRF 校验，非机密）。 */
  callback_url: string
  /** 投递状态：PENDING | PROCESSING | RETRYING | DELIVERED | DEAD_LETTER | DISABLED。 */
  status: string
  /** 已尝试次数（>=0）。 */
  attempt_count: number
  /** 最近一次 HTTP 状态码（[100,599]）；后端 omitempty，无尝试时缺省不返回。 */
  last_http_status?: number
  /** 最近一次错误码（varchar(64)）；后端 omitempty，无错误时缺省不返回。 */
  last_error_code?: string
  /** 下一次重试时刻（RFC3339，NOT NULL）。 */
  next_attempt_at: string
  /** 送达时刻（RFC3339）；后端 omitempty，仅 DELIVERED 终态时存在。 */
  delivered_at?: string
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[WebhookDelivery]。 */
export interface WebhookDeliveryPage {
  items: WebhookDelivery[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅支持 limit（分页大小）与 cursor（不透明游标），
 * 无任何服务端过滤维度。
 */
export interface ListWebhookDeliveriesParams {
  limit?: number
  cursor?: string
}

const WEBHOOK_DELIVERIES_PATH = '/webhook-deliveries'

/**
 * GET /webhook-deliveries —— 游标分页列出 webhook 投递台账（DESC 最新优先，游标不透明）。
 * 仅透传 limit / cursor（后端无过滤维度）。
 */
export async function listWebhookDeliveries(
  params: ListWebhookDeliveriesParams = {},
): Promise<WebhookDeliveryPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<WebhookDeliveryPage>>(
    WEBHOOK_DELIVERIES_PATH,
    { params: query },
  )
  return response.data.data
}
