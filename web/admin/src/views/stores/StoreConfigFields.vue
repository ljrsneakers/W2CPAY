<script setup lang="ts">
import { MATCHING_MODES } from './format'

// 创建与编辑店铺共用的 7 个已支持配置字段：
//   名称 / 域名 / 计价货币 / 匹配模式 / 发票 TTL / 迟付窗口 / 加价（bps）。
// 后端 store.update_configuration 当前仅覆盖这些字段；callback / origins / IP 规则 /
// 品牌(Logo) 等尚属后端缺口（success_url/cancel_url/logo_url 只读、写负载禁止携带）。
// 该组件为纯展示组件：渲染的 el-form-item 依赖父级 el-form 提供的校验上下文
// （rules 与 :model 定义在父级），因此 form 必须是父级 el-form 的 :model。
export interface StoreConfigModel {
  name: string
  domain: string
  default_pricing_currency: string
  matching_mode: string
  invoice_ttl_seconds: number
  late_payment_window_seconds: number
  markup_bps: number
}

const props = defineProps<{
  /** 与父级 el-form :model 同一个响应式对象（按引用共享，子组件直接改动即可回传）。 */
  form: StoreConfigModel
  disabled?: boolean
}>()

// 直接引用同一响应式对象；不解构以保留响应性。
const form = props.form

function onCurrencyInput(value: string | number): void {
  form.default_pricing_currency = String(value).toUpperCase()
}

function onDomainInput(value: string | number): void {
  // 后端要求域名全小写 ASCII，这里同步小写并去除首尾空白。
  form.domain = String(value).trim().toLowerCase()
}
</script>

<template>
  <el-form-item label="名称" prop="name">
    <el-input
      v-model="form.name"
      :disabled="disabled"
      maxlength="160"
      show-word-limit
      placeholder="店铺名称（1-160 个字符）"
    />
  </el-form-item>

  <el-form-item label="域名" prop="domain">
    <el-input
      :model-value="form.domain"
      :disabled="disabled"
      maxlength="253"
      placeholder="如 shop.example.com（全小写，至少含一个点）"
      @update:model-value="onDomainInput"
    />
  </el-form-item>

  <el-form-item label="计价货币" prop="default_pricing_currency">
    <el-input
      :model-value="form.default_pricing_currency"
      :disabled="disabled"
      maxlength="20"
      placeholder="如 USD、USDT（大写字母/数字）"
      @update:model-value="onCurrencyInput"
    />
  </el-form-item>

  <el-form-item label="匹配模式" prop="matching_mode">
    <el-select
      v-model="form.matching_mode"
      :disabled="disabled"
      placeholder="选择收款匹配模式"
      style="width: 100%"
    >
      <el-option
        v-for="mode in MATCHING_MODES"
        :key="mode.value"
        :label="mode.label"
        :value="mode.value"
      />
    </el-select>
  </el-form-item>

  <el-form-item label="发票有效期（秒）" prop="invoice_ttl_seconds">
    <el-input-number
      v-model="form.invoice_ttl_seconds"
      :disabled="disabled"
      :min="60"
      :max="86400"
      :step="60"
      :precision="0"
      controls-position="right"
    />
    <span class="config-fields__hint">取值 60 - 86400 秒（1 分钟 - 1 天）</span>
  </el-form-item>

  <el-form-item label="迟付窗口（秒）" prop="late_payment_window_seconds">
    <el-input-number
      v-model="form.late_payment_window_seconds"
      :disabled="disabled"
      :min="0"
      :max="2592000"
      :step="60"
      :precision="0"
      controls-position="right"
    />
    <span class="config-fields__hint">取值 0 - 2592000 秒（最长 30 天），0 表示不接受迟付</span>
  </el-form-item>

  <el-form-item label="加价（bps）" prop="markup_bps">
    <el-input-number
      v-model="form.markup_bps"
      :disabled="disabled"
      :min="0"
      :max="10000"
      :step="1"
      :precision="0"
      controls-position="right"
    />
    <span class="config-fields__hint">1 bps = 0.01%，取值 0 - 10000</span>
  </el-form-item>
</template>

<style scoped>
.config-fields__hint {
  margin-left: 12px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
</style>
