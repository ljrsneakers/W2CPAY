import ElementPlus from 'element-plus'
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { nextTick } from 'vue'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import WebhookEndpointView from './WebhookEndpointView.vue'
import {
  disableWebhookEndpoint,
  getWebhookEndpoint,
} from '@/api/webhookEndpoints'

// 共享的 auth 门控 mock（vi.hoisted 使其可在被提升的 vi.mock 工厂中引用）。
const authMocks = vi.hoisted(() => ({ hasAllPermissions: vi.fn((_: readonly string[]) => true) }))

// mock 读/写 API 客户端：读取 + 本用例会触发的“停用”写命令；其余写命令给出占位以避免
// 视图在 setup 期引用未定义的具名导出。常量给出与后端一致的边界值。
vi.mock('@/api/webhookEndpoints', () => ({
  getWebhookEndpoint: vi.fn(),
  requestWebhookEndpointVerification: vi.fn(),
  activateWebhookEndpoint: vi.fn(),
  rotateWebhookEndpointSecret: vi.fn(),
  disableWebhookEndpoint: vi.fn(),
  WEBHOOK_ROTATE_GRACE_MIN_SECONDS: 60,
  WEBHOOK_ROTATE_GRACE_MAX_SECONDS: 86400,
}))

vi.mock('@/stores/auth', () => ({
  useAuthStore: () => ({ hasAllPermissions: authMocks.hasAllPermissions }),
}))

const replace = vi.fn()
const push = vi.fn()
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ query: {} }),
    useRouter: () => ({ replace, push }),
  }
})

const mockedGet = getWebhookEndpoint as unknown as ReturnType<typeof vi.fn>
const mockedDisable = disableWebhookEndpoint as unknown as ReturnType<typeof vi.fn>

const ENDPOINT_NO = `whep_${'a'.repeat(20)}`

function endpointFixture(overrides: Record<string, unknown> = {}) {
  return {
    endpoint_no: ENDPOINT_NO,
    url: 'https://example.com/hook',
    description: '生产回调',
    status: 'ACTIVE',
    is_default: true,
    secret_version: 2,
    version: 3,
    ...overrides,
  }
}

let wrapper: ReturnType<typeof mountView> | null = null

function mountView() {
  // attachTo body：让停用等 el-dialog 的 teleport 内容进入真实 document.body，
  // 使弹窗内的 textarea/按钮可被 document.body 查询取到（默认会被收拢进 wrapper）。
  return mount(WebhookEndpointView, { attachTo: document.body, global: { plugins: [ElementPlus] } })
}

// 填入合法范围并查询，加载出给定状态的端点。
async function queryWith(status: string) {
  mockedGet.mockResolvedValue(endpointFixture({ status }))
  wrapper = mountView()
  const inputs = wrapper.findAll('input')
  await inputs[0].setValue('m_test01')
  await inputs[1].setValue('s_test01')
  await inputs[2].setValue(ENDPOINT_NO)
  const queryButton = wrapper.findAll('button').find((b) => b.text().includes('查询'))
  await queryButton!.trigger('click')
  await flushPromises()
  return wrapper
}

function cardButtonTexts(w: ReturnType<typeof mountView>): string[] {
  return w.findAll('button').map((b) => b.text())
}

describe('WebhookEndpointView（查询/详情 + 写生命周期）', () => {
  beforeEach(() => {
    mockedGet.mockReset()
    mockedDisable.mockReset()
    replace.mockReset()
    push.mockReset()
    authMocks.hasAllPermissions.mockReset()
    authMocks.hasAllPermissions.mockReturnValue(true)
    document.body.innerHTML = ''
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = null
  })

  it('初始渲染标题与安全提示，且未自动查询（无深链参数）', () => {
    wrapper = mountView()
    expect(wrapper.text()).toContain('Webhook 端点')
    expect(wrapper.text()).toContain('绝不返回明文 Webhook 密钥')
    expect(mockedGet).not.toHaveBeenCalled()
  })

  it('填入合法范围并查询 → 调用只读 API 并渲染返回的非密字段', async () => {
    const w = await queryWith('ACTIVE')
    expect(mockedGet).toHaveBeenCalledWith('m_test01', 's_test01', ENDPOINT_NO)
    expect(replace).toHaveBeenCalled()
    const text = w.text()
    expect(text).toContain(ENDPOINT_NO)
    expect(text).toContain('https://example.com/hook')
    expect(text).toContain('生产回调')
    expect(text).toContain('已启用')
  })

  it('形态非法时不发起查询（前端即时拦截）', async () => {
    wrapper = mountView()
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('not-a-merchant')
    await inputs[1].setValue('s_test01')
    await inputs[2].setValue(ENDPOINT_NO)
    const queryButton = wrapper.findAll('button').find((b) => b.text().includes('查询'))
    await queryButton!.trigger('click')
    await flushPromises()
    expect(mockedGet).not.toHaveBeenCalled()
  })

  it('PENDING_VERIFY：展示“发起验证/激活/轮换密钥/停用”四个写操作', async () => {
    const w = await queryWith('PENDING_VERIFY')
    const texts = cardButtonTexts(w)
    expect(texts).toContain('发起验证')
    expect(texts).toContain('激活')
    expect(texts).toContain('轮换密钥')
    expect(texts).toContain('停用')
  })

  it('ACTIVE：仅展示“轮换密钥/停用”，不展示“发起验证/激活”', async () => {
    const w = await queryWith('ACTIVE')
    const texts = cardButtonTexts(w)
    expect(texts).toContain('轮换密钥')
    expect(texts).toContain('停用')
    expect(texts).not.toContain('发起验证')
    expect(texts).not.toContain('激活')
  })

  it('DISABLED：不展示任何写操作按钮', async () => {
    const w = await queryWith('DISABLED')
    const texts = cardButtonTexts(w)
    expect(texts).not.toContain('发起验证')
    expect(texts).not.toContain('激活')
    expect(texts).not.toContain('轮换密钥')
    expect(texts).not.toContain('停用')
  })

  it('无 store.write 权限时：隐藏“创建端点”与全部写操作按钮', async () => {
    authMocks.hasAllPermissions.mockReturnValue(false)
    const w = await queryWith('PENDING_VERIFY')
    const texts = cardButtonTexts(w)
    expect(texts).not.toContain('创建端点')
    expect(texts).not.toContain('发起验证')
    expect(texts).not.toContain('激活')
    expect(texts).not.toContain('轮换密钥')
    expect(texts).not.toContain('停用')
  })

  it('点击“创建端点”跳转到创建页并带上当前商户/门店范围', async () => {
    const w = await queryWith('ACTIVE')
    const createButton = w.findAll('button').find((b) => b.text() === '创建端点')
    expect(createButton).toBeTruthy()
    await createButton!.trigger('click')
    expect(push).toHaveBeenCalledWith({
      name: 'webhook-endpoint-create',
      query: { merchant_no: 'm_test01', store_no: 's_test01' },
    })
  })

  it('停用流程：确认后调用停用写命令并回传 expected_version', async () => {
    mockedDisable.mockResolvedValue({
      endpoint: endpointFixture({ status: 'DISABLED', version: 4 }),
      secret_disclosed: false,
    })
    const w = await queryWith('ACTIVE')

    const disableButton = w.findAll('button').find((b) => b.text() === '停用')
    await disableButton!.trigger('click')
    await nextTick()
    await flushPromises()

    // 停用弹窗经 teleport 挂到 body：填写原因并确认。
    const textarea = document.body.querySelector('textarea') as HTMLTextAreaElement
    expect(textarea).toBeTruthy()
    await new DOMWrapper(textarea).setValue('迁移到新端点，停用旧端点')

    const confirmButton = Array.from(document.body.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('确认停用'),
    ) as HTMLButtonElement
    expect(confirmButton).toBeTruthy()
    await new DOMWrapper(confirmButton).trigger('click')
    await flushPromises()

    expect(mockedDisable).toHaveBeenCalledTimes(1)
    const [merchantNo, storeNo, endpointNo, input] = mockedDisable.mock.calls[0]
    expect(merchantNo).toBe('m_test01')
    expect(storeNo).toBe('s_test01')
    expect(endpointNo).toBe(ENDPOINT_NO)
    expect(input).toEqual({ expected_version: 3, reason: '迁移到新端点，停用旧端点' })
  })
})
