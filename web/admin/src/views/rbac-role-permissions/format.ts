// RBAC 角色 -> 权限台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端角色范围类型映射为中文标签与标签色。
 * 后端取值（ck_roles_scope_type 背书）：PLATFORM | MERCHANT。
 * PLATFORM 为平台级角色（warning，权限更广、更需关注）；MERCHANT 为商户级角色（info）。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function scopeTypeMeta(scopeType: string): { label: string; type: TagType } {
  switch (scopeType) {
    case 'PLATFORM':
      return { label: '平台', type: 'warning' }
    case 'MERCHANT':
      return { label: '商户', type: 'info' }
    default:
      return { label: scopeType || '未知', type: 'info' }
  }
}

/**
 * 把 is_system 布尔映射为中文标签与标签色：系统内置角色（info，不可改）与自定义角色
 * （primary）。
 */
export function systemRoleMeta(isSystem: boolean): { label: string; type: TagType } {
  return isSystem
    ? { label: '系统内置', type: 'info' }
    : { label: '自定义', type: 'primary' }
}

/**
 * 展示可空字符串字段（如 permission_description）：原样回显，缺省或空串回退占位符。
 * 绝不对其做 Number() 或任何算术转换。
 */
export function dash(v?: string): string {
  return v || '—'
}

/**
 * 把一个角色授予的权限数组摘要为逗号分隔的 code 串，供表格单元格紧凑展示。
 * 空数组回退占位符“—”（该角色尚无任何授予）。
 */
export function permissionCodesSummary(
  permissions: { permission_code: string }[] | undefined | null,
): string {
  if (!permissions || permissions.length === 0) {
    return '—'
  }
  return permissions.map((p) => p.permission_code).join('、')
}
