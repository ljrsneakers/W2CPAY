<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'

// 一次性明文签名密钥披露弹窗（镜像 ApiKeySecretDialog）。安全约定：明文 webhook_secret
// 仅在创建/轮换响应里返回一次，关闭后无法再次查看。因此本弹窗：
//   - 用醒目告警强调“仅显示一次、关闭即不可恢复”；
//   - 提供一键复制；
//   - 强制勾选“我已安全保存”后才允许关闭（禁用点击遮罩/ESC/关闭按钮的意外关闭）。
const props = defineProps<{
  visible: boolean
  /** 公开端点编号（endpoint_no，可安全展示）。 */
  endpointNo: string
  /** 明文签名密钥（webhook_secret，base64url）；仅此一次可见。 */
  secret: string
  /** 该密钥的版本号（secret_version），便于事后核对。 */
  secretVersion: number
  /** 标题随场景变化：创建成功 / 轮换成功。 */
  title?: string
}>()

const emit = defineEmits<{
  /** 用户确认已保存并关闭弹窗。父组件应在此清空内存中的明文。 */
  (event: 'confirm'): void
}>()

const acknowledged = ref(false)

// 每次弹窗打开时复位“我已保存”勾选，避免沿用上一次的状态。
watch(
  () => props.visible,
  (visible) => {
    if (visible) {
      acknowledged.value = false
    }
  },
)

const canClose = computed(() => acknowledged.value)
const dialogTitle = computed(() => props.title ?? 'Webhook 签名密钥')

async function copySecret(): Promise<void> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(props.secret)
    } else {
      // 退化路径：clipboard API 不可用时用临时 textarea + execCommand 复制。
      const textarea = document.createElement('textarea')
      textarea.value = props.secret
      textarea.style.position = 'fixed'
      textarea.style.opacity = '0'
      document.body.appendChild(textarea)
      textarea.select()
      document.execCommand('copy')
      document.body.removeChild(textarea)
    }
    ElMessage.success('已复制到剪贴板')
  } catch {
    ElMessage.warning('复制失败，请手动选择并复制')
  }
}

function onConfirm(): void {
  if (!canClose.value) {
    return
  }
  emit('confirm')
}
</script>

<template>
  <el-dialog
    :model-value="visible"
    :title="dialogTitle"
    width="560px"
    :close-on-click-modal="false"
    :close-on-press-escape="false"
    :show-close="false"
    align-center
  >
    <el-alert
      class="secret-dialog__warn"
      type="warning"
      :closable="false"
      show-icon
      title="请立即保存以下明文签名密钥"
    >
      <template #default>
        此密钥<strong>仅显示这一次</strong>，关闭本窗口后将<strong>无法再次查看</strong>。
        请将其安全保存到你的密钥管理系统，并据此校验 webhook 投递签名；若丢失，只能轮换密钥以获取新值。
      </template>
    </el-alert>

    <div class="secret-dialog__field">
      <div class="secret-dialog__label">端点编号（endpoint_no，可公开）</div>
      <div class="secret-dialog__mono secret-dialog__mono--muted">{{ endpointNo }}</div>
    </div>

    <div class="secret-dialog__field">
      <div class="secret-dialog__label">明文签名密钥（webhook_secret，仅此一次）</div>
      <div class="secret-dialog__secret-row">
        <code class="secret-dialog__mono secret-dialog__secret">{{ secret }}</code>
        <el-button type="primary" plain @click="copySecret">复制</el-button>
      </div>
    </div>

    <div class="secret-dialog__field">
      <div class="secret-dialog__label">密钥版本（secret_version，便于事后核对）</div>
      <div class="secret-dialog__mono secret-dialog__mono--muted">{{ secretVersion }}</div>
    </div>

    <el-checkbox v-model="acknowledged" class="secret-dialog__ack">
      我已将该明文签名密钥安全保存，理解关闭后无法再次查看。
    </el-checkbox>

    <template #footer>
      <el-button type="primary" :disabled="!canClose" @click="onConfirm">
        我已保存，关闭
      </el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.secret-dialog__warn {
  margin-bottom: 16px;
}
.secret-dialog__field {
  margin-bottom: 14px;
}
.secret-dialog__label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
  margin-bottom: 6px;
}
.secret-dialog__mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
  font-size: 13px;
  word-break: break-all;
}
.secret-dialog__mono--muted {
  color: var(--el-text-color-regular);
}
.secret-dialog__secret-row {
  display: flex;
  align-items: flex-start;
  gap: 8px;
}
.secret-dialog__secret {
  flex: 1;
  padding: 10px 12px;
  background: var(--el-fill-color-light);
  border: 1px solid var(--el-border-color);
  border-radius: 6px;
  color: var(--el-color-danger);
}
.secret-dialog__ack {
  margin-top: 4px;
}
</style>
