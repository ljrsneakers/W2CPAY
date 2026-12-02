<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import * as authApi from '@/api/auth'
import { ApiError, toApiError } from '@/api/errors'
import { useAuthStore } from '@/stores/auth'

// Two-step login loop:
//   step 'credentials' -> POST /auth/login  -> preauth_token
//   step 'mfa'         -> POST /auth/mfa/verify (+ /me) -> session established
const auth = useAuthStore()
const router = useRouter()
const route = useRoute()

type Step = 'credentials' | 'mfa'
const step = ref<Step>('credentials')

const form = reactive({
  identifier: '',
  password: '',
  code: '',
})

const preauthToken = ref<string | null>(null)
const submitting = ref(false)
const errorMessage = ref<string | null>(null)

const credentialsValid = computed(
  () => form.identifier.trim().length > 0 && form.password.length > 0,
)
const codeValid = computed(() => /^\d{6}$/.test(form.code))

/** Map backend error codes / rate limiting to operator-facing Chinese copy. */
function describeError(error: ApiError): string {
  if (error.isRateLimited) {
    const wait = error.retryAfterSeconds
    return wait
      ? `尝试过于频繁，请在 ${wait} 秒后重试。`
      : '尝试过于频繁，请稍后再试。'
  }
  switch (error.code) {
    case 'authentication_failed':
    case 'invalid_credentials':
      return '用户名或密码不正确。'
    case 'invalid_code':
    case 'mfa_failed':
      return '验证码不正确或已过期，请重新输入。'
    case 'preauth_expired':
    case 'preauth_invalid':
      return '登录会话已过期，请重新输入用户名和密码。'
    case 'NETWORK_ERROR':
      return '网络异常，请检查连接后重试。'
    default:
      return error.message || '登录失败，请重试。'
  }
}

async function onSubmitCredentials(): Promise<void> {
  if (!credentialsValid.value || submitting.value) {
    return
  }
  submitting.value = true
  errorMessage.value = null
  try {
    const result = await authApi.login(form.identifier.trim(), form.password)
    preauthToken.value = result.preauth_token
    step.value = 'mfa'
  } catch (error) {
    errorMessage.value = describeError(toApiError(error))
  } finally {
    submitting.value = false
  }
}

async function onSubmitMfa(): Promise<void> {
  if (!codeValid.value || submitting.value || !preauthToken.value) {
    return
  }
  submitting.value = true
  errorMessage.value = null
  try {
    await auth.completeLogin(preauthToken.value, form.code.trim())
    ElMessage.success('登录成功')
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : null
    await router.replace(redirect ?? { name: 'dashboard' })
  } catch (error) {
    const apiError = toApiError(error)
    errorMessage.value = describeError(apiError)
    // A dead pre-auth token means the operator must restart from step 1.
    if (apiError.code === 'preauth_expired' || apiError.code === 'preauth_invalid') {
      step.value = 'credentials'
      preauthToken.value = null
      form.code = ''
    }
  } finally {
    submitting.value = false
  }
}

function backToCredentials(): void {
  step.value = 'credentials'
  errorMessage.value = null
  form.code = ''
  preauthToken.value = null
}
</script>

<template>
  <div class="login">
    <el-card class="login__card" shadow="never">
      <h1 class="login__title">W2C Crypto Pay 管理后台</h1>
      <p class="login__subtitle">
        {{ step === 'credentials' ? '请输入账号凭据' : '请输入身份验证器动态验证码' }}
      </p>

      <el-alert
        v-if="errorMessage"
        class="login__error"
        :title="errorMessage"
        type="error"
        :closable="false"
        show-icon
      />

      <form v-if="step === 'credentials'" @submit.prevent="onSubmitCredentials">
        <el-input
          v-model="form.identifier"
          class="login__field"
          placeholder="用户名 / 邮箱"
          size="large"
          autocomplete="username"
        />
        <el-input
          v-model="form.password"
          class="login__field"
          type="password"
          placeholder="密码"
          size="large"
          autocomplete="current-password"
          show-password
          @keyup.enter="onSubmitCredentials"
        />
        <el-button
          class="login__submit"
          type="primary"
          size="large"
          :loading="submitting"
          :disabled="!credentialsValid"
          @click="onSubmitCredentials"
        >
          下一步
        </el-button>
      </form>

      <form v-else @submit.prevent="onSubmitMfa">
        <el-input
          v-model="form.code"
          class="login__field"
          placeholder="6 位动态验证码"
          size="large"
          maxlength="6"
          inputmode="numeric"
          autocomplete="one-time-code"
          @keyup.enter="onSubmitMfa"
        />
        <el-button
          class="login__submit"
          type="primary"
          size="large"
          :loading="submitting"
          :disabled="!codeValid"
          @click="onSubmitMfa"
        >
          登录
        </el-button>
        <el-button class="login__back" text @click="backToCredentials">返回上一步</el-button>
      </form>
    </el-card>
  </div>
</template>

<style scoped>
.login {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--el-bg-color-page);
  padding: 24px;
}
.login__card {
  width: 100%;
  max-width: 380px;
}
.login__title {
  margin: 0 0 4px;
  font-size: 18px;
  font-weight: 600;
}
.login__subtitle {
  margin: 0 0 20px;
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.login__error {
  margin-bottom: 16px;
}
.login__field {
  margin-bottom: 16px;
}
.login__submit {
  width: 100%;
}
.login__back {
  width: 100%;
  margin: 12px 0 0;
}
</style>
