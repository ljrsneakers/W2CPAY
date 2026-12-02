<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'

import { createStore, type CreateStoreInput } from '@/api/stores'
import { messageForApiError } from '@/api/errors'
import { promptForStepUpCode, StepUpCancelledError } from '@/components/stepUpController'
import StoreConfigFields, { type StoreConfigModel } from './StoreConfigFields.vue'
import { storeCreateEditRules } from './rules'

// 创建店铺表单。所属商户由路由参数 merchantNo 决定（从店铺列表页选定后带入）。
// 提交时触发 Step-up（TOTP）弹窗，成功后跳转到新店铺详情页。
const route = useRoute()
const router = useRouter()

const merchantNo = computed(() => String(route.params.merchantNo ?? ''))

interface CreateForm extends StoreConfigModel {
  reason: string
}

const form = reactive<CreateForm>({
  name: '',
  domain: '',
  default_pricing_currency: 'USD',
  matching_mode: 'SHARED_EXACT',
  invoice_ttl_seconds: 900,
  late_payment_window_seconds: 0,
  markup_bps: 0,
  reason: '',
})

const formRef = ref<FormInstance>()
const submitting = ref(false)

const rules: FormRules<CreateForm> = storeCreateEditRules

async function onSubmit(): Promise<void> {
  const instance = formRef.value
  if (!instance || !merchantNo.value) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const input: CreateStoreInput = {
    name: form.name.trim(),
    domain: form.domain.trim().toLowerCase(),
    default_pricing_currency: form.default_pricing_currency,
    matching_mode: form.matching_mode,
    invoice_ttl_seconds: form.invoice_ttl_seconds,
    late_payment_window_seconds: form.late_payment_window_seconds,
    markup_bps: form.markup_bps,
    reason: form.reason.trim(),
  }

  submitting.value = true
  try {
    const store = await createStore(merchantNo.value, input, promptForStepUpCode)
    ElMessage.success(`店铺「${store.name}」创建成功`)
    await router.push({
      name: 'store-detail',
      params: { merchantNo: store.merchant_no, storeNo: store.store_no },
    })
  } catch (error) {
    if (error instanceof StepUpCancelledError) {
      ElMessage.info('已取消二次验证，未创建店铺')
      return
    }
    ElMessage.error(messageForApiError(error))
  } finally {
    submitting.value = false
  }
}

function onCancel(): void {
  router.push({ name: 'store-list', query: { merchant: merchantNo.value } })
}
</script>

<template>
  <div class="store-create">
    <div class="store-create__head">
      <h2 class="store-create__title">创建店铺</h2>
      <el-button text @click="onCancel">返回列表</el-button>
    </div>

    <el-alert
      class="store-create__note"
      :title="`将在商户 ${merchantNo} 下创建店铺；创建为高风险操作，提交时需完成二次验证（TOTP）。`"
      type="info"
      :closable="false"
      show-icon
    />

    <el-card shadow="never">
      <el-form
        ref="formRef"
        :model="form"
        :rules="rules"
        label-width="160px"
        :disabled="submitting"
        @submit.prevent
      >
        <StoreConfigFields :form="form" />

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
.store-create__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.store-create__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.store-create__note {
  margin-bottom: 16px;
}
</style>
