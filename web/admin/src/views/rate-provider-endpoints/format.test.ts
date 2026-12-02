import { describe, expect, it } from 'vitest'

import { authSchemeMeta, dash, endpointKindMeta, endpointStatusMeta } from './format'

describe('endpointStatusMeta', () => {
  it('映射后端全部 2 种端点状态为中文标签与标签色', () => {
    expect(endpointStatusMeta('ACTIVE')).toEqual({ label: '启用', type: 'success' })
    expect(endpointStatusMeta('DISABLED')).toEqual({ label: '停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(endpointStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(endpointStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('endpointKindMeta', () => {
  it('映射后端全部 2 种端点类型为中文标签与标签色', () => {
    expect(endpointKindMeta('HTTPS_JSON')).toEqual({ label: 'HTTPS JSON', type: 'primary' })
    expect(endpointKindMeta('INTERNAL_FIXED')).toEqual({ label: '内部固定', type: 'info' })
  })

  it('未知类型原样回显并用 info 标签；空串回退“原样”', () => {
    expect(endpointKindMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(endpointKindMeta('')).toEqual({ label: '原样', type: 'info' })
  })
})

describe('authSchemeMeta', () => {
  it('映射后端全部 4 种鉴权方案为中文标签与标签色', () => {
    expect(authSchemeMeta('NONE')).toEqual({ label: '无', type: 'info' })
    expect(authSchemeMeta('API_KEY_HEADER')).toEqual({ label: 'API Key 头', type: 'warning' })
    expect(authSchemeMeta('BEARER_TOKEN')).toEqual({ label: 'Bearer', type: 'warning' })
    expect(authSchemeMeta('HMAC_SHA256')).toEqual({ label: 'HMAC-SHA256', type: 'warning' })
  })

  it('未知方案原样回显并用 info 标签；空串回退“原样”', () => {
    expect(authSchemeMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(authSchemeMeta('')).toEqual({ label: '原样', type: 'info' })
  })
})

describe('dash', () => {
  it('空值回退占位符“—”；非空原样返回', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash('')).toBe('—')
    expect(dash('x')).toBe('x')
  })
})
