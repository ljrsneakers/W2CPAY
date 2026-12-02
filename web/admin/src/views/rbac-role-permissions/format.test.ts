import { describe, expect, it } from 'vitest'

import { dash, permissionCodesSummary, scopeTypeMeta, systemRoleMeta } from './format'

describe('scopeTypeMeta', () => {
  it('映射后端 2 种角色范围类型为中文标签与标签色', () => {
    expect(scopeTypeMeta('PLATFORM')).toEqual({ label: '平台', type: 'warning' })
    expect(scopeTypeMeta('MERCHANT')).toEqual({ label: '商户', type: 'info' })
  })

  it('未知范围类型原样回显并用 info 标签；空串回退“未知”', () => {
    expect(scopeTypeMeta('GLOBAL')).toEqual({ label: 'GLOBAL', type: 'info' })
    expect(scopeTypeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('systemRoleMeta：is_system 布尔映射', () => {
  it('系统内置角色', () => {
    expect(systemRoleMeta(true)).toEqual({ label: '系统内置', type: 'info' })
  })

  it('自定义角色', () => {
    expect(systemRoleMeta(false)).toEqual({ label: '自定义', type: 'primary' })
  })
})

describe('dash：可空字符串原样回显，空值回退占位符', () => {
  it('非空值原样返回', () => {
    expect(dash('View platform system settings')).toBe('View platform system settings')
    expect(dash('setting.read')).toBe('setting.read')
  })

  it('空串或缺省回退占位符“—”（合法的空描述不误判）', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})

describe('permissionCodesSummary：权限 code 摘要', () => {
  it('把权限数组摘要为顿号分隔的 code 串', () => {
    expect(
      permissionCodesSummary([
        { permission_code: 'invoice.read' },
        { permission_code: 'setting.read' },
      ]),
    ).toBe('invoice.read、setting.read')
  })

  it('单条权限原样回显 code', () => {
    expect(permissionCodesSummary([{ permission_code: 'audit.read' }])).toBe('audit.read')
  })

  it('空数组 / 缺省回退占位符“—”（尚无任何授予的角色）', () => {
    expect(permissionCodesSummary([])).toBe('—')
    expect(permissionCodesSummary(undefined)).toBe('—')
    expect(permissionCodesSummary(null)).toBe('—')
  })
})
