import { describe, expect, it } from 'vitest'

import {
  dash,
  findingTypeMeta,
  fundingOutcomeMeta,
  mayHaveEscapedMeta,
  paidOutboxStateMeta,
  priorStatusMeta,
  reasonCodeMeta,
} from './format'

describe('findingTypeMeta', () => {
  it('映射后端全部 3 种发现类型为中文标签与标签色', () => {
    expect(findingTypeMeta('LATE_FINALITY_CONTRADICTION')).toEqual({
      label: '迟到最终性矛盾',
      type: 'warning',
    })
    expect(findingTypeMeta('CANONICAL_REORG_CONFLICT')).toEqual({
      label: '规范链重组冲突',
      type: 'danger',
    })
    expect(findingTypeMeta('ADDITIONAL_EXACT_TRANSFER')).toEqual({
      label: '额外精确转账',
      type: 'warning',
    })
  })

  it('未知类型原样回显并用 info 标签；空串回退“未知”', () => {
    expect(findingTypeMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(findingTypeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('reasonCodeMeta', () => {
  it('映射后端全部 3 种原因码为中文标签与标签色', () => {
    expect(reasonCodeMeta('V29_LATE_FINALITY_CONTRADICTION')).toEqual({
      label: 'V29 迟到最终性',
      type: 'info',
    })
    expect(reasonCodeMeta('V29_CANONICAL_REORG_CONFLICT')).toEqual({
      label: 'V29 链重组冲突',
      type: 'info',
    })
    expect(reasonCodeMeta('V29_ADDITIONAL_EXACT_TRANSFER')).toEqual({
      label: 'V29 额外转账',
      type: 'info',
    })
  })

  it('未知原因码原样回显并用 info 标签；空串回退“未知”', () => {
    expect(reasonCodeMeta('V29_OTHER')).toEqual({ label: 'V29_OTHER', type: 'info' })
    expect(reasonCodeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('paidOutboxStateMeta', () => {
  it('映射后端全部 5 种 paid-outbox 状态为中文标签与标签色', () => {
    expect(paidOutboxStateMeta('PENDING')).toEqual({ label: '待发布', type: 'info' })
    expect(paidOutboxStateMeta('FAILED')).toEqual({ label: '失败', type: 'danger' })
    expect(paidOutboxStateMeta('PROCESSING')).toEqual({ label: '处理中', type: 'warning' })
    expect(paidOutboxStateMeta('PUBLISHED')).toEqual({ label: '已发布', type: 'success' })
    expect(paidOutboxStateMeta('DEAD')).toEqual({ label: '死信', type: 'danger' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(paidOutboxStateMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(paidOutboxStateMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('priorStatusMeta', () => {
  it('映射后端全部 2 种先前发票状态为中文标签与标签色', () => {
    expect(priorStatusMeta('PAID')).toEqual({ label: '已支付', type: 'success' })
    expect(priorStatusMeta('MANUAL_REVIEW')).toEqual({ label: '人工审查', type: 'warning' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(priorStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(priorStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('fundingOutcomeMeta', () => {
  it('映射 EXACT 为中文标签与标签色', () => {
    expect(fundingOutcomeMeta('EXACT')).toEqual({ label: '精确', type: 'success' })
  })

  it('未知结果原样回显并用 info 标签；空串回退“未知”', () => {
    expect(fundingOutcomeMeta('OVERPAID')).toEqual({ label: 'OVERPAID', type: 'info' })
    expect(fundingOutcomeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('mayHaveEscapedMeta：以布尔判定重复下发风险', () => {
  it('true → 疑似逃逸 / danger', () => {
    expect(mayHaveEscapedMeta(true)).toEqual({ label: '疑似逃逸', type: 'danger' })
  })

  it('false → 未逃逸 / success', () => {
    expect(mayHaveEscapedMeta(false)).toEqual({ label: '未逃逸', type: 'success' })
  })
})

describe('dash：十进制文本原样回显，空值回退占位符', () => {
  it('非空值原样返回', () => {
    expect(dash('1.234500')).toBe('1.234500')
    expect(dash('0')).toBe('0')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})
