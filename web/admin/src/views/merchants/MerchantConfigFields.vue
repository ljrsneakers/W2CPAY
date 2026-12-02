<script setup lang="ts">
import { COMMON_TIMEZONES } from './format'

// 创建与编辑商户共用的 4 个配置字段（名称 / 时区 / 计价货币 / 默认加价）。
// 该组件为纯展示组件：它渲染的 el-form-item 依赖父级 el-form 提供的
// 校验上下文（rules 与 :model 定义在父级），因此 form 必须是父级 el-form 的 :model。
export interface MerchantConfigModel {
  name: string
  timezone: string
  default_pricing_currency: string
  default_markup_bps: number
}

const props = defineProps<{
  /** 与父级 el-form :model 同一个响应式对象（按引用共享，子组件直接改动即可回传）。 */
  form: MerchantConfigModel
  disabled?: boolean
}>()

// 直接引用同一响应式对象；不解构以保留响应性。
const form = props.form

function onCurrencyInput(value: string | number): void {
  form.default_pricing_currency = String(value).toUpperCase()
}
</script>

<template>
  <el-form-item label="名称" prop="name">
    <el-input
      v-model="form.name"
      :disabled="disabled"
      maxlength="160"
      show-word-limit
      placeholder="商户名称（1-160 个字符）"
    />
  </el-form-item>

  <el-form-item label="时区" prop="timezone">
    <el-select
      v-model="form.timezone"
      :disabled="disabled"
      filterable
      allow-create
      default-first-option
      placeholder="选择或输入 IANA 时区，如 Asia/Shanghai"
      style="width: 100%"
    >
      <el-option v-for="zone in COMMON_TIMEZONES" :key="zone" :label="zone" :value="zone" />
    </el-select>
  </el-form-item>

  <el-form-item label="默认计价货币" prop="default_pricing_currency">
    <el-input
      :model-value="form.default_pricing_currency"
      :disabled="disabled"
      maxlength="20"
      placeholder="如 USD、USDT（大写字母/数字）"
      @update:model-value="onCurrencyInput"
    />
  </el-form-item>

  <el-form-item label="默认加价（bps）" prop="default_markup_bps">
    <el-input-number
      v-model="form.default_markup_bps"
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
