import ElementPlus from 'element-plus'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import WebhookEndpointCreateView from './WebhookEndpointCreateView.vue'
import { createWebhookEndpoint } from '@/api/webhookEndpoints'

// 仅 mock 写 API 与 vue-router（避免真实网络与真实路由）。Step-up 编排在被 mock 的
// createWebhookEndpoint 内部发生，这里不会真正弹出验证码输入框。
vi.mock('@/api/webhookEndpoints', () => ({
  createWebhookEndpoint: vi.fn(),
}))

const push = vi.fn()
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ query: {} }),
    useRouter: () => ({ push, replace: vi.fn() }),
  }
})

const mockedCreate = createWebhookEndpoint as unknown as ReturnType<typeof vi.fn>

let wrapper: ReturnType<typeof mountView> | null = null

function mountView() {
  // attachTo body：让 el-dialog 的 teleport 内容进入真实 document.body，
  // 使一次性密钥弹窗可被 document.body 断言取到（@vue/test-utils 默认会把 teleport 收拢进 wrapper）。
  return mount(WebhookEndpointCreateView, { attachTo: document.body, global: { plugins: [ElementPlus] } })
}

describe('WebhookEndpointCreateView（创建端点冒烟）', () => {
  beforeEach(() => {
    mockedCreate.mockReset()
    push.mockReset()
    document.body.innerHTML = ''
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = null
  })

  it('渲染标题与“仅显示一次”的安全提示', () => {
    wrapper = mountView()
    expect(wrapper.text()).toContain('创建 Webhook 端点')
    expect(wrapper.text()).toContain('明文签名密钥仅在创建成功后显示一次')
  })

  it('填入合法表单并提交 → 调用创建 API，并一次性披露明文签名密钥', async () => {
    const endpointNo = `whep_${'a'.repeat(20)}`
    mockedCreate.mockResolvedValue({
      endpoint: {
        endpoint_no: endpointNo,
        url: 'https://hooks.example.com/pay',
        status: 'PENDING_VERIFY',
        is_default: false,
        secret_version: 1,
        version: 1,
      },
      webhook_secret: 'super-secret-value',
      secret_disclosed: true,
    })

    wrapper = mountView()
    const inputs = wrapper.findAll('input')
    // 顺序：商户编号 / 门店编号 / 回调 URL（描述、原因为 textarea）。
    await inputs[0].setValue('m_test01')
    await inputs[1].setValue('s_test01')
    await inputs[2].setValue('https://hooks.example.com/pay')
    const textareas = wrapper.findAll('textarea')
    // 顺序：描述（可选）/ 操作原因。
    await textareas[1].setValue('创建生产回调端点')

    const submit = wrapper.findAll('button').find((b) => b.text().includes('提交并二次验证'))
    expect(submit).toBeTruthy()
    await submit!.trigger('click')
    await flushPromises()

    expect(mockedCreate).toHaveBeenCalledTimes(1)
    const [merchantNo, storeNo, input] = mockedCreate.mock.calls[0]
    expect(merchantNo).toBe('m_test01')
    expect(storeNo).toBe('s_test01')
    expect(input).toEqual({ url: 'https://hooks.example.com/pay', reason: '创建生产回调端点' })

    // 一次性密钥弹窗经 teleport 挂到 body：应展示端点编号与明文密钥。
    expect(document.body.textContent).toContain(endpointNo)
    expect(document.body.textContent).toContain('super-secret-value')
    // 明文尚未确认保存前不跳转。
    expect(push).not.toHaveBeenCalled()
  })

  it('回调 URL 非法时前端即时拦截，不发起创建', async () => {
    wrapper = mountView()
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('m_test01')
    await inputs[1].setValue('s_test01')
    await inputs[2].setValue('http://insecure.example.com') // 非 https，应被拦截
    const textareas = wrapper.findAll('textarea')
    await textareas[1].setValue('原因')

    const submit = wrapper.findAll('button').find((b) => b.text().includes('提交并二次验证'))
    await submit!.trigger('click')
    await flushPromises()

    expect(mockedCreate).not.toHaveBeenCalled()
  })
})
