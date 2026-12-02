import { apiClient } from './http'
import { sha256Hex } from './hash'
import type {
  AdminEnvelope,
  StepUpActionCode,
  StepUpChallengeResponse,
  StepUpVerifyResponse,
} from './types'

// 高风险写操作的 Step-up 三步编排：
//   (1) challenge  POST /auth/step-up-challenges     { action, resource_type, resource_ref, request_body_sha256 }
//   (2) verify     POST /auth/step-up-challenges/verify { challenge_token, code }  -> proof_token
//   (3) replay     携带 X-W2CPay-Step-Up: proof_token 发起原始写请求
//
// 核心不变量是 body 字节的不可变性：第 1 步参与哈希的确切字节，必须等于第 3 步实际
// 发送的字节。这里在最开始就把 body 冻结为一个 JSON 字符串，并把该字符串同时用于哈希
// 与发送（http.ts 的 canonicalBody 对字符串原样透传），从而保证 SHA-256 绑定不漂移。
//
// 注意：后端挑战接口（internal/auth/step_up_http.go）严格要求恰好 4 个字段
// action / resource_type / resource_ref / request_body_sha256，多一个或少一个都会
// 被拒绝为 400。HTTP 方法与规范路由由后端依据 action 在服务端派生，前端不发送
// request_method（前端仍需自己知道 method 以便第 3 步重放用正确的动词）。

/** 后端挑战处理器读取的字段（internal/auth/step_up_http.go）。 */
export interface StepUpChallengeRequest {
  action: StepUpActionCode | string
  /** 资源类型，如 MERCHANT_COLLECTION / MERCHANT / STORE / API_KEY。 */
  resource_type: string
  /** 该动作所针对的稳定公开引用（如 merchant_no，或集合固定引用）。 */
  resource_ref: string
  /** 确切请求体字节的小写十六进制 SHA-256。 */
  request_body_sha256: string
}

/** 向操作员索取 TOTP 验证码；运行时接入 StepUpDialog。 */
export type StepUpCodePrompt = (challenge: StepUpChallengeResponse) => Promise<string>

export interface WithStepUpOptions<TBody> {
  action: StepUpActionCode | string
  /** step-up 资源类型（后端 resource_type）。 */
  resourceType: string
  /** step-up 资源公开引用（后端 resource_ref）。 */
  resourceRef: string
  /** 目标端点，相对 apiClient 的 baseURL。 */
  url: string
  method?: 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  /** 写入负载；只冻结一次，重放时逐字节复用。 */
  body: TBody
  /** 获取 6 位 TOTP 验证码（通常是弹窗）。 */
  promptForCode: StepUpCodePrompt
}

/** POST /auth/step-up-challenges —— 开启一个与本次确切 body 绑定的挑战。 */
async function createChallenge(
  request: StepUpChallengeRequest,
): Promise<StepUpChallengeResponse> {
  const response = await apiClient.post<StepUpChallengeResponse>(
    '/auth/step-up-challenges',
    request,
  )
  return response.data
}

/** POST /auth/step-up-challenges/verify —— 用挑战 + TOTP 换取一次性 proof。 */
async function verifyChallenge(
  challengeToken: string,
  code: string,
): Promise<StepUpVerifyResponse> {
  const response = await apiClient.post<StepUpVerifyResponse>(
    '/auth/step-up-challenges/verify',
    { challenge_token: challengeToken, code },
  )
  return response.data
}

/**
 * 为一次高风险写执行完整的 挑战 -> 验证 -> 重放 流程，并返回解包后的响应数据。
 * 任一步失败都会抛出 ApiError（由调用方决定如何提示；STEP_UP_REJECTED 可用新验证码重试）。
 */
export async function withStepUp<TBody, TResp>(
  options: WithStepUpOptions<TBody>,
): Promise<TResp> {
  const method = options.method ?? 'POST'

  // 只冻结 body 一次。该确切字符串既用于哈希也用于发送，从而 request_body_sha256
  // 绑定与实际传输的字节精确一致。
  const frozenBody = JSON.stringify(options.body ?? null)
  const bodyHash = await sha256Hex(frozenBody)

  const challenge = await createChallenge({
    action: options.action,
    resource_type: options.resourceType,
    resource_ref: options.resourceRef,
    request_body_sha256: bodyHash,
  })

  const code = await options.promptForCode(challenge)
  const verified = await verifyChallenge(challenge.challenge_token, code)

  const response = await apiClient.request<AdminEnvelope<TResp>>({
    url: options.url,
    method,
    data: frozenBody, // 字符串 -> 原样发送，与哈希输入逐字节一致
    headers: { 'Content-Type': 'application/json' },
    stepUpProof: verified.proof_token,
  })

  return response.data.data
}
