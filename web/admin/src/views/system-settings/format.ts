// 系统配置台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端作用域类型映射为中文标签与标签色。
 * 后端取值（ck_system_settings_scope 背书）：PLATFORM / MERCHANT / STORE。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function scopeTypeMeta(scope: string): { label: string; type: TagType } {
  switch (scope) {
    case 'PLATFORM':
      return { label: '平台', type: 'primary' }
    case 'MERCHANT':
      return { label: '商户', type: 'success' }
    case 'STORE':
      return { label: '店铺', type: 'warning' }
    default:
      return { label: scope || '未知', type: 'info' }
  }
}

/**
 * 值是否被后端隐藏。加密行（is_encrypted）或后端判定为敏感的明文键（value_withheld）
 * 一律隐藏。二者取或，与后端 SQL 的 value_withheld 语义一致并做纵深防御：即便某一标记
 * 意外缺失，另一标记也能兜住,绝不误把疑似机密值展示出来。
 */
export function isValueWithheld(item: {
  is_encrypted?: boolean
  value_withheld?: boolean
}): boolean {
  return item.value_withheld === true || item.is_encrypted === true
}

/**
 * 被隐藏值的展示占位。加密与否用不同文案，便于运营区分“已加密”与“敏感明文”，
 * 但两者都只显示键存在、值一律不展示。
 */
export function withheldValueLabel(item: { is_encrypted?: boolean }): string {
  return item.is_encrypted ? '（已加密，未展示）' : '（敏感值，未展示）'
}

/**
 * 明文值展示（仅对未隐藏行调用）：字符串原样回显（绝不 Number() 或任何算术转换），
 * null / undefined 回退占位符，其余 JSON 类型（number / boolean / object / array）
 * 以稳定 JSON 文本呈现。
 */
export function formatSettingValue(v: unknown): string {
  if (v == null) {
    return '—'
  }
  if (typeof v === 'string') {
    return v
  }
  try {
    return JSON.stringify(v)
  } catch {
    return '—'
  }
}
