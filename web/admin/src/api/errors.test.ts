import { describe, expect, it } from 'vitest'

import { ApiError, messageForApiError, toApiError } from './errors'

// 构造一个形似 AxiosError 的对象（isAxiosError=true 即可被 axios.isAxiosError 识别）。
// status 缺省表示“无响应”（网络层错误）。
function fakeAxiosError(opts: {
  status?: number
  data?: unknown
  headers?: Record<string, unknown>
  message?: string
}): unknown {
  return {
    isAxiosError: true,
    message: opts.message ?? 'request failed',
    response:
      opts.status === undefined
        ? undefined
        : { status: opts.status, data: opts.data, headers: opts.headers ?? {} },
  }
}

// 信封式错误体（tenant/webhook 读写端点）：{ success:false, error:{ code, message } }。
function enveloped(code: string, message = 'msg'): unknown {
  return { success: false, error: { code, message } }
}

describe('toApiError', () => {
  it('解析信封式错误：提取 code 与 message，并带上 HTTP 状态', () => {
    const err = toApiError(fakeAxiosError({ status: 409, data: enveloped('VERSION_CONFLICT') }))
    expect(err).toBeInstanceOf(ApiError)
    expect(err.status).toBe(409)
    expect(err.code).toBe('VERSION_CONFLICT')
    expect(err.message).toBe('msg')
    expect(err.isConflict).toBe(true)
    expect(err.isVersionConflict).toBe(true)
  })

  it('解析扁平式 auth 错误：error 为字符串时 code=message=该字符串', () => {
    const err = toApiError(fakeAxiosError({ status: 401, data: { error: 'authentication_failed' } }))
    expect(err.status).toBe(401)
    expect(err.code).toBe('authentication_failed')
    expect(err.isUnauthenticated).toBe(true)
  })

  it('无响应视为网络错误：status=0、code=NETWORK_ERROR', () => {
    const err = toApiError(fakeAxiosError({}))
    expect(err.status).toBe(0)
    expect(err.code).toBe('NETWORK_ERROR')
  })

  it('解析 Retry-After 响应头为秒数', () => {
    const err = toApiError(fakeAxiosError({ status: 429, data: {}, headers: { 'retry-after': '30' } }))
    expect(err.isRateLimited).toBe(true)
    expect(err.retryAfterSeconds).toBe(30)
  })

  it('识别幂等冲突与 403 授权失败', () => {
    expect(toApiError(fakeAxiosError({ status: 409, data: enveloped('IDEMPOTENCY_CONFLICT') })).isIdempotencyConflict).toBe(true)
    expect(toApiError(fakeAxiosError({ status: 403, data: enveloped('FORBIDDEN') })).isForbidden).toBe(true)
  })

  it('识别 Step-up 拒绝（信封与扁平两种写法）', () => {
    expect(toApiError(fakeAxiosError({ status: 401, data: enveloped('STEP_UP_REJECTED') })).isStepUpRejected).toBe(true)
    expect(toApiError(fakeAxiosError({ status: 401, data: { error: 'step_up_rejected' } })).isStepUpRejected).toBe(true)
  })

  it('原样返回已是 ApiError 的输入', () => {
    const original = new ApiError(400, 'INVALID_REQUEST', 'x', null, null)
    expect(toApiError(original)).toBe(original)
  })

  it('普通 Error 归一化为 CLIENT_ERROR', () => {
    const err = toApiError(new Error('boom'))
    expect(err.status).toBe(0)
    expect(err.code).toBe('CLIENT_ERROR')
    expect(err.message).toBe('boom')
  })

  it('未知（非 Error）值归一化为 CLIENT_ERROR', () => {
    const err = toApiError('weird')
    expect(err.code).toBe('CLIENT_ERROR')
    expect(err.message).toBe('unknown error')
  })
})

describe('messageForApiError', () => {
  it('按错误码返回中文文案', () => {
    expect(messageForApiError(fakeAxiosError({ status: 409, data: enveloped('VERSION_CONFLICT') }))).toBe(
      '该资源已被他人修改，请刷新后基于最新版本重试。',
    )
    expect(messageForApiError(fakeAxiosError({ status: 409, data: enveloped('IDEMPOTENCY_CONFLICT') }))).toContain(
      '幂等冲突',
    )
    expect(messageForApiError(fakeAxiosError({ status: 409, data: enveloped('INVALID_STATE_TRANSITION') }))).toBe(
      '当前状态不允许该操作。',
    )
    expect(messageForApiError(fakeAxiosError({ status: 404, data: enveloped('RESOURCE_NOT_FOUND') }))).toBe(
      '目标资源不存在或已被删除。',
    )
    // Webhook 端点写命令的 409 专用冲突码（后端 WEBHOOK_ENDPOINT_CONFLICT）。
    expect(messageForApiError(fakeAxiosError({ status: 409, data: enveloped('WEBHOOK_ENDPOINT_CONFLICT') }))).toContain(
      '刷新后基于最新版本重试',
    )
    expect(messageForApiError(fakeAxiosError({ status: 400, data: enveloped('INVALID_REQUEST') }))).toBe(
      '请求参数不合法，请检查输入后重试。',
    )
  })

  it('Step-up 拒绝返回二次验证失败文案', () => {
    expect(messageForApiError(fakeAxiosError({ status: 401, data: enveloped('STEP_UP_REJECTED') }))).toContain(
      '二次验证失败',
    )
  })

  it('403（无匹配错误码）回退到无权限文案', () => {
    expect(messageForApiError(fakeAxiosError({ status: 403, data: enveloped('FORBIDDEN') }))).toBe(
      '您没有执行该操作的权限。',
    )
  })

  it('429 带 Retry-After 时给出等待秒数', () => {
    expect(
      messageForApiError(fakeAxiosError({ status: 429, data: {}, headers: { 'retry-after': '12' } })),
    ).toBe('操作过于频繁，请在 12 秒后重试。')
  })

  it('503 返回服务不可用文案', () => {
    expect(messageForApiError(fakeAxiosError({ status: 503, data: {} }))).toBe('服务暂时不可用，请稍后重试。')
  })

  it('网络错误返回网络异常文案', () => {
    expect(messageForApiError(fakeAxiosError({}))).toBe('网络异常，请检查连接后重试。')
  })

  it('未知错误返回通用失败文案', () => {
    expect(messageForApiError(fakeAxiosError({ status: 500, data: {} }))).toBe('操作失败，请稍后重试。')
  })
})
