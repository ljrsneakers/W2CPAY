import ElementPlus from 'element-plus'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import LoginView from './LoginView.vue'
import * as authApi from '@/api/auth'

// mock 认证 API 客户端与 vue-router（不触发真实网络与真实路由跳转）。
vi.mock('@/api/auth', () => ({
  login: vi.fn(),
  verifyMfa: vi.fn(),
  refreshSession: vi.fn(),
  fetchMe: vi.fn(),
  logout: vi.fn(),
}))

vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ query: {} }),
    useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  }
})

const mockedLogin = authApi.login as unknown as ReturnType<typeof vi.fn>

describe('LoginView（两步登录冒烟）', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    mockedLogin.mockReset()
  })

  it('渲染凭据步骤标题与副标题', () => {
    const wrapper = mount(LoginView, { global: { plugins: [ElementPlus] } })
    expect(wrapper.text()).toContain('W2C Crypto Pay 管理后台')
    expect(wrapper.text()).toContain('请输入账号凭据')
  })

  it('填入用户名/密码并提交 → 调用 login 并进入 MFA 步骤', async () => {
    mockedLogin.mockResolvedValue({ preauth_token: 'pre-tok', expires_at: '2099-01-01T00:00:00Z' })

    const wrapper = mount(LoginView, { global: { plugins: [ElementPlus] } })
    const inputs = wrapper.findAll('input')
    expect(inputs.length).toBeGreaterThanOrEqual(2)
    await inputs[0].setValue('operator@example.com')
    await inputs[1].setValue('super-secret')

    const nextButton = wrapper.findAll('button').find((b) => b.text().includes('下一步'))
    expect(nextButton).toBeTruthy()
    await nextButton!.trigger('click')
    await flushPromises()

    expect(mockedLogin).toHaveBeenCalledWith('operator@example.com', 'super-secret')
    // 进入第二步：副标题切换为动态验证码提示。
    expect(wrapper.text()).toContain('请输入身份验证器动态验证码')
  })
})
