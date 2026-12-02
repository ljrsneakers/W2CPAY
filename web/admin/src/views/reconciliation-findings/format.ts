// 对账取证发现台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端发现类型映射为中文标签与标签色。
 * 后端取值（与 reason_code 1:1 绑定，见 ck_payment_reconciliation_finding_type）：
 *   LATE_FINALITY_CONTRADICTION / CANONICAL_REORG_CONFLICT / ADDITIONAL_EXACT_TRANSFER。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function findingTypeMeta(type: string): { label: string; type: TagType } {
  switch (type) {
    case 'LATE_FINALITY_CONTRADICTION':
      return { label: '迟到最终性矛盾', type: 'warning' }
    case 'CANONICAL_REORG_CONFLICT':
      return { label: '规范链重组冲突', type: 'danger' }
    case 'ADDITIONAL_EXACT_TRANSFER':
      return { label: '额外精确转账', type: 'warning' }
    default:
      return { label: type || '未知', type: 'info' }
  }
}

/**
 * 把后端原因码映射为中文标签与标签色。
 * 后端取值：V29_LATE_FINALITY_CONTRADICTION / V29_CANONICAL_REORG_CONFLICT /
 * V29_ADDITIONAL_EXACT_TRANSFER（各与一个发现类型绑定）。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function reasonCodeMeta(code: string): { label: string; type: TagType } {
  switch (code) {
    case 'V29_LATE_FINALITY_CONTRADICTION':
      return { label: 'V29 迟到最终性', type: 'info' }
    case 'V29_CANONICAL_REORG_CONFLICT':
      return { label: 'V29 链重组冲突', type: 'info' }
    case 'V29_ADDITIONAL_EXACT_TRANSFER':
      return { label: 'V29 额外转账', type: 'info' }
    default:
      return { label: code || '未知', type: 'info' }
  }
}

/**
 * 把先前 paid-outbox 状态映射为中文标签与标签色。
 * 后端取值（ck_payment_reconciliation_paid_outbox）：
 *   PENDING / FAILED / PROCESSING / PUBLISHED / DEAD。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function paidOutboxStateMeta(state: string): { label: string; type: TagType } {
  switch (state) {
    case 'PENDING':
      return { label: '待发布', type: 'info' }
    case 'FAILED':
      return { label: '失败', type: 'danger' }
    case 'PROCESSING':
      return { label: '处理中', type: 'warning' }
    case 'PUBLISHED':
      return { label: '已发布', type: 'success' }
    case 'DEAD':
      return { label: '死信', type: 'danger' }
    default:
      return { label: state || '未知', type: 'info' }
  }
}

/**
 * 把发现前的发票状态映射为中文标签与标签色。
 * 后端取值（ck_payment_reconciliation_versions）：PAID / MANUAL_REVIEW。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function priorStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'PAID':
      return { label: '已支付', type: 'success' }
    case 'MANUAL_REVIEW':
      return { label: '人工审查', type: 'warning' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把先前资金结果映射为中文标签与标签色。
 * 后端取值（ck_payment_reconciliation_money 断言恒为 EXACT）：EXACT。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function fundingOutcomeMeta(outcome: string): { label: string; type: TagType } {
  switch (outcome) {
    case 'EXACT':
      return { label: '精确', type: 'success' }
    default:
      return { label: outcome || '未知', type: 'info' }
  }
}

/**
 * 把 paid_outbox_may_have_escaped 布尔映射为中文标签与标签色。
 * true 表示重复下发风险信号（paid-outbox 可能已逃逸），红色高亮；
 * false 表示未逃逸，绿色。
 */
export function mayHaveEscapedMeta(escaped: boolean): { label: string; type: TagType } {
  return escaped
    ? { label: '疑似逃逸', type: 'danger' }
    : { label: '未逃逸', type: 'success' }
}

/**
 * 展示十进制文本字段：后端以 numeric::text 原样输出，前端不解析、不做算术，
 * 仅原样回显。缺省或空串回退占位符。
 */
export function dash(v?: string): string {
  return v || '—'
}
