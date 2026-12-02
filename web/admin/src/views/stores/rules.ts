import type { FormRules } from 'element-plus'

import type { StoreConfigModel } from './StoreConfigFields.vue'

// 创建与编辑店铺共用的表单校验规则，严格对齐后端 internal/tenant 的写负载约束，
// 尽量在提交前拦截明显非法的输入（后端仍会二次强校验）。

/** 域名规则：全小写 ASCII，至少两段（含点），各段 1..63 且首尾为字母/数字、中间可含连字符。 */
const DOMAIN_PATTERN =
  /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/

export interface StoreConfigWithReason extends StoreConfigModel {
  reason: string
}

export const storeCreateEditRules: FormRules<StoreConfigWithReason> = {
  name: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        const trimmed = (value ?? '').trim()
        if (trimmed.length < 1 || trimmed.length > 160) {
          callback(new Error('名称需为 1-160 个字符'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
  domain: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        const normalized = (value ?? '').trim().toLowerCase()
        if (normalized.length < 3 || normalized.length > 253) {
          callback(new Error('域名长度需为 3-253 个字符'))
          return
        }
        if (!DOMAIN_PATTERN.test(normalized)) {
          callback(new Error('请填写合法域名（全小写，至少含一个点，如 shop.example.com）'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
  default_pricing_currency: [
    {
      required: true,
      pattern: /^[A-Z0-9]{1,20}$/,
      message: '货币代码需为 1-20 位大写字母或数字',
      trigger: 'blur',
    },
  ],
  matching_mode: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        if (value !== 'SHARED_EXACT' && value !== 'EXCLUSIVE_ADDRESS') {
          callback(new Error('请选择匹配模式'))
          return
        }
        callback()
      },
      trigger: 'change',
    },
  ],
  invoice_ttl_seconds: [
    {
      required: true,
      type: 'number',
      min: 60,
      max: 86400,
      message: '发票有效期需在 60 - 86400 秒之间',
      trigger: 'change',
    },
  ],
  late_payment_window_seconds: [
    {
      required: true,
      type: 'number',
      min: 0,
      max: 2592000,
      message: '迟付窗口需在 0 - 2592000 秒之间',
      trigger: 'change',
    },
  ],
  markup_bps: [
    {
      required: true,
      type: 'number',
      min: 0,
      max: 10000,
      message: '加价需在 0 - 10000 之间',
      trigger: 'change',
    },
  ],
  reason: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        const trimmed = (value ?? '').trim()
        if (trimmed.length < 1 || trimmed.length > 512) {
          callback(new Error('操作原因需为 1-512 个字符'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
}

/** 激活等仅需“操作原因”的表单规则。 */
export const reasonOnlyRules: FormRules<{ reason: string }> = {
  reason: storeCreateEditRules.reason,
}
