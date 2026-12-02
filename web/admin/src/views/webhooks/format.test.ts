import { describe, expect, it } from 'vitest'

import {
  GRACE_SECONDS_PRESETS,
  isLikelyEndpointNo,
  isLikelyMerchantNo,
  isLikelyStoreNo,
  isLikelyVerificationId,
  isLikelyWebhookUrl,
  webhookStatusMeta,
} from './format'

describe('webhookStatusMeta', () => {
  it('映射三种后端状态为中文标签与标签色', () => {
    expect(webhookStatusMeta('ACTIVE')).toEqual({ label: '已启用', type: 'success' })
    expect(webhookStatusMeta('PENDING_VERIFY')).toEqual({ label: '待验证', type: 'warning' })
    expect(webhookStatusMeta('DISABLED')).toEqual({ label: '已停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(webhookStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(webhookStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('编号形态校验', () => {
  it('isLikelyMerchantNo', () => {
    expect(isLikelyMerchantNo('m_test01')).toBe(true)
    expect(isLikelyMerchantNo('s_test01')).toBe(false)
    expect(isLikelyMerchantNo('m_')).toBe(false)
    expect(isLikelyMerchantNo('m_a')).toBe(false) // 至少首尾两个字符
    expect(isLikelyMerchantNo('')).toBe(false)
  })

  it('isLikelyStoreNo', () => {
    expect(isLikelyStoreNo('s_test01')).toBe(true)
    expect(isLikelyStoreNo('m_test01')).toBe(false)
    expect(isLikelyStoreNo('s_')).toBe(false)
  })

  it('isLikelyEndpointNo：镜像后端 whep_ + 16..64 位字母数字（总长 21..69）', () => {
    expect(isLikelyEndpointNo(`whep_${'a'.repeat(16)}`)).toBe(true)
    expect(isLikelyEndpointNo(`whep_${'A1b2'.repeat(4)}`)).toBe(true) // 16 位混合大小写数字
    expect(isLikelyEndpointNo(`whep_${'a'.repeat(64)}`)).toBe(true)
    expect(isLikelyEndpointNo(`whep_${'a'.repeat(15)}`)).toBe(false) // 太短
    expect(isLikelyEndpointNo(`whep_${'a'.repeat(65)}`)).toBe(false) // 太长
    expect(isLikelyEndpointNo(`whep_${'a'.repeat(15)}-`)).toBe(false) // 含非字母数字
    expect(isLikelyEndpointNo('who_aaaaaaaaaaaaaaaa')).toBe(false) // 前缀错误
    expect(isLikelyEndpointNo('')).toBe(false)
  })

  it('isLikelyVerificationId：镜像后端 UUID（8-4-4-4-12 小写十六进制）', () => {
    expect(isLikelyVerificationId('018f7c6a-1b2c-4d3e-8f9a-0b1c2d3e4f5a')).toBe(true)
    expect(isLikelyVerificationId('018F7C6A-1B2C-4D3E-8F9A-0B1C2D3E4F5A')).toBe(false) // 大写不接受
    expect(isLikelyVerificationId('018f7c6a1b2c4d3e8f9a0b1c2d3e4f5a')).toBe(false) // 缺少连字符
    expect(isLikelyVerificationId('not-a-uuid')).toBe(false)
    expect(isLikelyVerificationId('')).toBe(false)
  })
})

describe('isLikelyWebhookUrl：轻量校验（后端 NormalizeURL 为最终权威）', () => {
  it('接受 https 多段 DNS 名（可省略端口或显式 443）', () => {
    expect(isLikelyWebhookUrl('https://hooks.example.com/pay')).toBe(true)
    expect(isLikelyWebhookUrl('https://a.b.example.com')).toBe(true)
    expect(isLikelyWebhookUrl('https://example.com:443/path?x=1')).toBe(true)
  })

  it('拒绝非 https、IP、用户信息、片段、非法端口与单段主机', () => {
    expect(isLikelyWebhookUrl('http://example.com')).toBe(false) // 非 https
    expect(isLikelyWebhookUrl('https://203.0.113.5/pay')).toBe(false) // IPv4
    expect(isLikelyWebhookUrl('https://[2001:db8::1]/pay')).toBe(false) // IPv6
    expect(isLikelyWebhookUrl('https://user:pass@example.com')).toBe(false) // 含用户信息
    expect(isLikelyWebhookUrl('https://example.com/pay#frag')).toBe(false) // 含片段
    expect(isLikelyWebhookUrl('https://example.com:8443/pay')).toBe(false) // 非 443 端口
    expect(isLikelyWebhookUrl('https://localhost')).toBe(false) // 单段主机
    expect(isLikelyWebhookUrl(' https://example.com')).toBe(false) // 含前导空白
    expect(isLikelyWebhookUrl('')).toBe(false)
  })
})

describe('GRACE_SECONDS_PRESETS：旧密钥宽限期预设', () => {
  it('全部落在后端边界 60..86400 内且含 24 小时上限', () => {
    expect(GRACE_SECONDS_PRESETS.length).toBeGreaterThan(0)
    for (const preset of GRACE_SECONDS_PRESETS) {
      expect(preset.seconds).toBeGreaterThanOrEqual(60)
      expect(preset.seconds).toBeLessThanOrEqual(86400)
      expect(typeof preset.label).toBe('string')
    }
    expect(GRACE_SECONDS_PRESETS.some((p) => p.seconds === 86400)).toBe(true)
  })
})
