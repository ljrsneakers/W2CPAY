import { describe, expect, it } from 'vitest'

import { dash, ipRuleActionMeta } from './format'

describe('ipRuleActionMeta', () => {
  it('映射 ALLOW 为“允许”成功标签', () => {
    expect(ipRuleActionMeta('ALLOW')).toEqual({ label: '允许', type: 'success' })
  })

  it('防御式映射 DENY / BLOCK 为“拒绝”危险标签', () => {
    expect(ipRuleActionMeta('DENY')).toEqual({ label: '拒绝', type: 'danger' })
    expect(ipRuleActionMeta('BLOCK')).toEqual({ label: '拒绝', type: 'danger' })
  })

  it('未知动作原样回显并用 info 标签；空串回退“原样”', () => {
    expect(ipRuleActionMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(ipRuleActionMeta('')).toEqual({ label: '原样', type: 'info' })
  })
})

describe('dash', () => {
  it('缺省 / 空值显示破折号；有值原样返回', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash('')).toBe('—')
    expect(dash('x')).toBe('x')
  })
})
