<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import { cancelStepUp, stepUpState, submitStepUpCode } from './stepUpController'

// Shared TOTP modal for high-risk (step-up) writes. Mounted once at the app
// root; driven entirely by stepUpState so any page's withStepUp() call can use it.
const code = ref('')

// Reset the field whenever a new challenge opens.
watch(
  () => stepUpState.visible,
  (visible) => {
    if (visible) {
      code.value = ''
    }
  },
)

const canSubmit = computed(() => /^\d{6}$/.test(code.value) && !stepUpState.submitting)

function onSubmit(): void {
  if (!canSubmit.value) {
    return
  }
  stepUpState.submitting = true
  submitStepUpCode(code.value.trim())
}

function onCancel(): void {
  cancelStepUp()
}
</script>

<template>
  <el-dialog
    :model-value="stepUpState.visible"
    title="二次验证（高风险操作）"
    width="420px"
    :close-on-click-modal="false"
    :show-close="false"
    @close="onCancel"
  >
    <p class="step-up__hint">
      此操作需要二次授权。请输入身份验证器 App 中的 6 位动态验证码以继续。
    </p>
    <el-input
      v-model="code"
      maxlength="6"
      placeholder="6 位验证码"
      inputmode="numeric"
      autocomplete="one-time-code"
      size="large"
      @keyup.enter="onSubmit"
    />
    <el-alert
      v-if="stepUpState.errorMessage"
      class="step-up__error"
      :title="stepUpState.errorMessage"
      type="error"
      :closable="false"
      show-icon
    />
    <template #footer>
      <el-button @click="onCancel">取消</el-button>
      <el-button type="primary" :loading="stepUpState.submitting" :disabled="!canSubmit" @click="onSubmit">
        确认
      </el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.step-up__hint {
  margin: 0 0 12px;
  color: var(--el-text-color-regular);
  font-size: 13px;
  line-height: 1.6;
}
.step-up__error {
  margin-top: 12px;
}
</style>
