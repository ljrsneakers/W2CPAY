<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'

import { createMerchant, type CreateMerchantInput } from '@/api/merchants'
import { messageForApiError } from '@/api/errors'
import { promptForStepUpCode, StepUpCancelledError } from '@/components/stepUpController'
import MerchantConfigFields, { type MerchantConfigModel } from './MerchantConfigFields.vue'

// 创建商户表单。提交时触发 Step-up（TOTP）弹窗，成功后跳转到新商户详情页。
const router = useRouter()

interface CreateForm extends MerchantConfigModel {
  reason: string
}

const form = reactive<CreateForm>({
  name: '',
  timezone: 'UTC',
  default_pricing_currency: 'USD',
  default_markup_bps: 0,
  reason: '',
})

const formRef = ref<FormInstance>()
const submitting = ref(false)

const rules: FormRules<CreateForm> = {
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
  timezone: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        if (!value || /\s/.test(value)) {
          callback(new Error('请填写不含空白字符的合法 IANA 时区'))
          return
        }
        callback()
      },
      trigger: 'change',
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
  default_markup_bps: [
    {
      required: true,
      type: 'number',
      min: 0,
      max: 10000,
      message: '默认加价需在 0 - 10000 之间',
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

async function onSubmit(): Promise<void> {
  const instance = formRef.value
  if (!instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const input: CreateMerchantInput = {
    name: form.name.trim(),
    timezone: form.timezone.trim(),
    default_pricing_currency: form.default_pricing_currency,
    default_markup_bps: form.default_markup_bps,
    reason: form.reason.trim(),
  }

  submitting.value = true
  try {
    const merchant = await createMerchant(input, promptForStepUpCode)
    ElMessage.success(`商户「${merchant.name}」创建成功`)
    await router.push({
      name: 'merchant-detail',
      params: { merchantNo: merchant.merchant_no },
    })
  } catch (error) {
    if (error instanceof StepUpCancelledError) {
      ElMessage.info('已取消二次验证，未创建商户')
      return
    }
    ElMessage.error(messageForApiError(error))
  } finally {
    submitting.value = false
  }
}

function onCancel(): void {
  router.push({ name: 'merchant-list' })
}
</script>

<template>
  <div class="merchant-create">
    <div class="merchant-create__head">
      <h2 class="merchant-create__title">创建商户</h2>
      <el-button text @click="onCancel">返回列表</el-button>
    </div>

    <el-alert
      class="merchant-create__note"
      title="创建为高风险操作，提交时需完成二次验证（TOTP）。"
      type="info"
      :closable="false"
      show-icon
    />

    <el-card shadow="never">
      <el-form
        ref="formRef"
        :model="form"
        :rules="rules"
        label-width="140px"
        :disabled="submitting"
        @submit.prevent
      >
        <MerchantConfigFields :form="form" />

        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="form.reason"
            type="textarea"
            :rows="3"
            maxlength="512"
            show-word-limit
            placeholder="记录本次创建的业务原因（将写入审计日志）"
          />
        </el-form-item>

        <el-form-item>
          <el-button type="primary" :loading="submitting" @click="onSubmit">
            提交并二次验证
          </el-button>
          <el-button @click="onCancel">取消</el-button>
        </el-form-item>
      </el-form>
    </el-card>
  </div>
</template>

<style scoped>
.merchant-create__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.merchant-create__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.merchant-create__note {
  margin-bottom: 16px;
}
</style>
