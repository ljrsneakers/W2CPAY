import { describe, expect, it } from 'vitest'

import { isLikelyCaseNo, manualReviewStatusMeta, yesNoLabel } from './format'

describe('manualReviewStatusMeta', () => {
  it('映射后端全部 4 种案件状态为中文标签与标签色', () => {
    expect(manualReviewStatusMeta('OPEN')).toEqual({ label: '待处理', type: 'warning' })
    expect(manualReviewStatusMeta('IN_PROGRESS')).toEqual({ label: '处理中', type: 'primary' })
    expect(manualReviewStatusMeta('RESOLVED')).toEqual({ label: '已解决', type: 'success' })
    expect(manualReviewStatusMeta('CANCELLED')).toEqual({ label: '已取消', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(manualReviewStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(manualReviewStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('isLikelyCaseNo：镜像后端 validateCaseNo（case_ 前缀 + 32 位小写十六进制）', () => {
  it('合法编号', () => {
    expect(isLikelyCaseNo(`case_${'a'.repeat(32)}`)).toBe(true)
    expect(isLikelyCaseNo('case_0123456789abcdef0123456789abcdef')).toBe(true)
  })

  it('非法编号', () => {
    expect(isLikelyCaseNo(`CASE_${'a'.repeat(32)}`)).toBe(false) // 前缀大写
    expect(isLikelyCaseNo(`c_${'a'.repeat(32)}`)).toBe(false) // 前缀错误
    expect(isLikelyCaseNo(`case_${'a'.repeat(31)}`)).toBe(false) // 少一位
    expect(isLikelyCaseNo(`case_${'a'.repeat(33)}`)).toBe(false) // 多一位
    expect(isLikelyCaseNo(`case_${'A'.repeat(32)}`)).toBe(false) // 大写十六进制
    expect(isLikelyCaseNo(`case_${'g'.repeat(32)}`)).toBe(false) // 非十六进制字符
    expect(isLikelyCaseNo('')).toBe(false)
  })
})

describe('yesNoLabel', () => {
  it('true → 是；false → 否', () => {
    expect(yesNoLabel(true)).toBe('是')
    expect(yesNoLabel(false)).toBe('否')
  })
})
