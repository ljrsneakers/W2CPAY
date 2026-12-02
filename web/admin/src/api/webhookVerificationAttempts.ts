import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Webhook Verification Attempt（webhook 端点验证尝试 / SSRF 与端点验证取证台账）Admin 只读 API
// 封装。字段严格对齐后端只读投影（internal/tenant/admin_webhook_verification_attempt_read.go 的
// WebhookVerificationAttempt，经 SECURITY DEFINER 函数 migrations/000064 curated 投影，并与该
// 函数 jsonb_build_object 的 14 个键逐字段互印）：
//   - 路由：GET /api/admin/v1/webhook-verification-attempts（列表端点，无单对象详情端点，
//     无导出端点）。axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为
//     '/webhook-verification-attempts'。
//   - 权限：只读 GET（后端服务层断言 setting.read + 平台范围），无任何写 / Step-up。
//   - 游标分页为 DESC（按内部 id、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：**无**。后端处理器（admin_webhook_verification_attempt_read_http.go）明确
//     “webhook 验证尝试台账无服务端业务过滤维度”，仅接受标准 limit / cursor 查询参数
//     （validateAdminReadListRequest 白名单）。故本封装只透传 limit / cursor。
//   - STAGED（未活）：本端点由默认关闭的 W2CPAY_WEBHOOK_VERIFICATION_ATTEMPT_READ_ENABLED
//     flag 门控，且依赖迁移 000064（schema>54，需 000055-057 cutover 后才 apply）。在开关
//     关闭 / 迁移未落地前，路由未挂载，调用会得到 404 —— 视图层据此优雅降级。
//
// 它记录 webhook 端点所有权 / 挑战验证作业的时间线：平台对某端点下发加密挑战，worker 解析
// 端点 URL、连接以证明控制权，尝试落入 PENDING / VERIFIED / FAILED / CONSUMED 之一。它回答
// “端点 X 是否曾验证通过、该次验证尝试实际解析到 / 连接自哪个 IP、若失败因何失败”。
//
// 取证字段语义（原样展示、绝不做算术 / Number 转换）：
//   - resolved_ip / remote_ip：该次尝试实际解析到的 IP / 远端 IP（inet::text，SSRF /
//     DNS 重绑定取证核心），字符串原样展示。
//   - evidence_sha256：证据（收据证明）的单向 sha256 摘要（64 位小写十六进制），仅用于判断
//     两次尝试是否产出相同证据；它是哈希、不是数字，绝不可 Number()。
//   - failure_code：失败原因码（^[A-Z0-9_]{3,64}$，面向运营），字符串原样展示。
// 数值语义：endpoint_config_version 后端为整型（JSON number，验证尝试落库时复制自端点的
// config_version，>=1），前端建模为 number。本传输模型不含任何内部 UUID、挑战密文 / nonce /
// 摘要、url_digest、密钥版本或租约 plumbing 字段（均已在数据库函数层排除）。

/**
 * webhook 验证尝试公共只读投影，逐字段对齐后端传输模型（json tag 一一对应）。
 * 可空字段（evidence_sha256 / resolved_ip / remote_ip / failure_code / verified_at /
 * consumed_at / failed_at）后端带 omitempty，缺失时不返回，故建模为可选。
 */
export interface WebhookVerificationAttempt {
  /** 端点公开编号（经 INNER JOIN webhook.endpoints 暴露，whep_...）。 */
  endpoint_no: string
  /** 端点主机（SSRF 校验过的 host，用于与 resolved_ip / remote_ip 比对做 DNS 重绑定检测）。 */
  endpoint_host: string
  /** 端点归一化回调 URL（https://，商户自配的验证目标）。 */
  endpoint_url: string
  /** 端点配置版本（>=1，验证尝试落库时复制自端点 config_version）。 */
  endpoint_config_version: number
  /**
   * 验证尝试状态（ck_webhook_verification_status 背书）：
   * PENDING | VERIFIED | FAILED | CONSUMED。
   */
  status: string
  /** 证据（收据证明）的 sha256 摘要（64 位小写十六进制），字符串原样展示；omitempty。 */
  evidence_sha256?: string
  /** 实际解析到的 IP（inet::text，SSRF 取证），字符串原样展示；omitempty。 */
  resolved_ip?: string
  /** 实际连接自的远端 IP（inet::text），字符串原样展示；omitempty。 */
  remote_ip?: string
  /** 失败原因码（^[A-Z0-9_]{3,64}$）；后端 omitempty，仅 FAILED 存在。 */
  failure_code?: string
  /** 挑战过期时刻（RFC3339，NOT NULL，且 > created_at）。 */
  expires_at: string
  /** 验证通过时刻（RFC3339）；后端 omitempty，仅 VERIFIED / CONSUMED 存在。 */
  verified_at?: string
  /** 挑战消费时刻（RFC3339）；后端 omitempty，仅 CONSUMED 存在。 */
  consumed_at?: string
  /** 失败时刻（RFC3339）；后端 omitempty，仅 FAILED 存在。 */
  failed_at?: string
  /** 挑战下发时刻（RFC3339，NOT NULL）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[WebhookVerificationAttempt]。 */
export interface WebhookVerificationAttemptPage {
  items: WebhookVerificationAttempt[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅支持 limit（分页大小）与 cursor（不透明游标），
 * 无任何服务端过滤维度。
 */
export interface ListWebhookVerificationAttemptsParams {
  limit?: number
  cursor?: string
}

const WEBHOOK_VERIFICATION_ATTEMPTS_PATH = '/webhook-verification-attempts'

/**
 * GET /webhook-verification-attempts —— 游标分页列出 webhook 验证尝试台账
 * （DESC 最新优先，游标不透明）。仅透传 limit / cursor（后端无过滤维度）。
 */
export async function listWebhookVerificationAttempts(
  params: ListWebhookVerificationAttemptsParams = {},
): Promise<WebhookVerificationAttemptPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<WebhookVerificationAttemptPage>>(
    WEBHOOK_VERIFICATION_ATTEMPTS_PATH,
    { params: query },
  )
  return response.data.data
}
