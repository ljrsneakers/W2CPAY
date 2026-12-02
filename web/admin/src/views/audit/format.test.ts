import { describe, expect, it } from 'vitest'

import { actorTypeMeta } from './format'

describe('actorTypeMeta', () => {
  it('映射后端 2 种执行者类型为中文标签与标签色', () => {
    expect(actorTypeMeta('USER')).toEqual({ label: '用户', type: 'primary' })
    expect(actorTypeMeta('SYSTEM')).toEqual({ label: '系统', type: 'info' })
  })

  it('未知取值原样回显并用 info 标签；空串回退“未知”', () => {
    expect(actorTypeMeta('BOT')).toEqual({ label: 'BOT', type: 'info' })
    expect(actorTypeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})
