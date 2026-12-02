import { describe, expect, it } from 'vitest'

import { dash, formatCount } from './format'

describe('dash：原子级十进制文本原样回显，空值回退占位符', () => {
  it('非空值原样返回；"0" 与高精度原子值均逐字保留', () => {
    expect(dash('0')).toBe('0')
    expect(dash('1000000')).toBe('1000000')
    expect(dash('0.000000000000000001')).toBe('0.000000000000000001')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})

describe('formatCount：整型计数原样转文本', () => {
  it('0 与正整数逐字返回', () => {
    expect(formatCount(0)).toBe('0')
    expect(formatCount(42)).toBe('42')
    expect(formatCount(1000000)).toBe('1000000')
  })
})
