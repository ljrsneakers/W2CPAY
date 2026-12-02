import { describe, expect, it } from 'vitest'

import {
  formatSettingValue,
  isValueWithheld,
  scopeTypeMeta,
  withheldValueLabel,
} from './format'

describe('scopeTypeMeta', () => {
  it('映射后端全部 3 种作用域为中文标签与标签色', () => {
    expect(scopeTypeMeta('PLATFORM')).toEqual({ label: '平台', type: 'primary' })
    expect(scopeTypeMeta('MERCHANT')).toEqual({ label: '商户', type: 'success' })
    expect(scopeTypeMeta('STORE')).toEqual({ label: '店铺', type: 'warning' })
  })

  it('未知作用域原样回显并用 info 标签；空串回退“未知”', () => {
    expect(scopeTypeMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(scopeTypeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('isValueWithheld：加密行或标记隐藏行一律视为隐藏（二者取或、纵深防御）', () => {
  it('is_encrypted 为真即隐藏', () => {
    expect(isValueWithheld({ is_encrypted: true, value_withheld: false })).toBe(true)
  })
  it('value_withheld 为真即隐藏', () => {
    expect(isValueWithheld({ is_encrypted: false, value_withheld: true })).toBe(true)
  })
  it('两者皆假才展示', () => {
    expect(isValueWithheld({ is_encrypted: false, value_withheld: false })).toBe(false)
  })
  it('标记缺失按未隐藏处理（但真实后端总会给出两标记）', () => {
    expect(isValueWithheld({})).toBe(false)
  })
})

describe('withheldValueLabel：加密与敏感明文用不同占位文案', () => {
  it('加密行显示“已加密，未展示”', () => {
    expect(withheldValueLabel({ is_encrypted: true })).toBe('（已加密，未展示）')
  })
  it('非加密（敏感明文）显示“敏感值，未展示”', () => {
    expect(withheldValueLabel({ is_encrypted: false })).toBe('（敏感值，未展示）')
  })
})

describe('formatSettingValue：明文值展示（字符串原样、绝不 Number()）', () => {
  it('字符串原样回显（含形似数字的字符串）', () => {
    expect(formatSettingValue('prod-cluster-a')).toBe('prod-cluster-a')
    expect(formatSettingValue('007')).toBe('007')
  })
  it('null / undefined 回退占位符“—”', () => {
    expect(formatSettingValue(null)).toBe('—')
    expect(formatSettingValue(undefined)).toBe('—')
  })
  it('数字 / 布尔 / 对象 / 数组以稳定 JSON 文本呈现', () => {
    expect(formatSettingValue(5)).toBe('5')
    expect(formatSettingValue(true)).toBe('true')
    expect(formatSettingValue({ a: 1 })).toBe('{"a":1}')
    expect(formatSettingValue([1, 2])).toBe('[1,2]')
  })
})
