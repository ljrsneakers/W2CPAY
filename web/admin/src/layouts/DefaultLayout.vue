<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'

import { useAuthStore } from '@/stores/auth'
import { Permission } from '@/api/types'

// Minimal app shell: fixed sidebar + topbar + routed content + logout. Business
// navigation is gated by the operator's live RBAC snapshot from /me.
const auth = useAuthStore()
const router = useRouter()

// 是否展示“商户”导航项：需要 merchant.read 权限（任一范围）。
const canReadMerchant = computed(() => auth.hasAllPermissions([Permission.MerchantRead]))
// 是否展示“店铺”导航项：需要 store.read 权限（任一范围）。
const canReadStore = computed(() => auth.hasAllPermissions([Permission.StoreRead]))
// 是否展示“API 密钥”导航项：需要 api_key.read 权限（任一范围）。
const canReadApiKey = computed(() => auth.hasAllPermissions([Permission.ApiKeyRead]))
// 是否展示“Webhook 端点”导航项：需要 webhook.read 权限（任一范围）。
const canReadWebhook = computed(() => auth.hasAllPermissions([Permission.WebhookRead]))
// 是否展示“发票”导航项：需要 invoice.read 权限（任一范围）。
const canReadInvoice = computed(() => auth.hasAllPermissions([Permission.InvoiceRead]))
// 是否展示“收款钱包”导航项：需要 wallet.read 权限（任一范围）。
const canReadWallet = computed(() => auth.hasAllPermissions([Permission.WalletRead]))
// 是否展示“审计日志”导航项：需要 audit.read 权限（任一范围）。
const canReadAudit = computed(() => auth.hasAllPermissions([Permission.AuditRead]))
// 是否展示“汇率与定价”“运维取证”“平台配置”三导航组：均需 setting.read 权限（任一范围，持有者恒平台范围）。
// 汇率与定价覆盖币种 / 链上资产 / 汇率对 / 汇率来源 / 报价台账 / 采集器配置·端点·运行时状态 +
// 汇率观测 / 报价候选（STAGED 058/060）；运维取证覆盖对账发现 / Webhook 投递 / 投递尝试 /
// Webhook 验证尝试 / 孤儿链上交易（STAGED 061/062/063/064/067）；平台配置覆盖 RBAC 角色权限 /
// 系统设置（STAGED 065/066）。STAGED 页在 cutover 前端点未挂载（404）→ 页面优雅降级为空态。
const canReadSetting = computed(() => auth.hasAllPermissions([Permission.SettingRead]))

const loggingOut = ref(false)
const username = computed(() => auth.username || '未知用户')
const scopeLabel = computed(() => (auth.hasPlatformScope ? '平台' : '商户'))

async function onLogout(): Promise<void> {
  try {
    await ElMessageBox.confirm('确定要退出登录吗？', '退出确认', {
      type: 'warning',
      confirmButtonText: '退出',
      cancelButtonText: '取消',
    })
  } catch {
    return // operator dismissed the confirm
  }
  loggingOut.value = true
  try {
    await auth.logout()
    ElMessage.success('已退出登录')
    await router.replace({ name: 'login' })
  } finally {
    loggingOut.value = false
  }
}
</script>

<template>
  <el-container class="shell">
    <el-aside width="220px" class="shell__aside">
      <div class="shell__brand">W2C Crypto Pay</div>
      <el-menu :default-active="$route.path" router class="shell__menu">
        <el-menu-item index="/">
          <span>概览</span>
        </el-menu-item>
        <el-menu-item v-if="canReadMerchant" index="/merchants">
          <span>商户</span>
        </el-menu-item>
        <el-menu-item v-if="canReadStore" index="/stores">
          <span>店铺</span>
        </el-menu-item>
        <el-menu-item v-if="canReadApiKey" index="/api-keys">
          <span>API 密钥</span>
        </el-menu-item>
        <el-menu-item v-if="canReadWebhook" index="/webhook-endpoints">
          <span>Webhook 端点</span>
        </el-menu-item>
        <el-menu-item v-if="canReadInvoice" index="/invoices">
          <span>发票</span>
        </el-menu-item>
        <el-menu-item v-if="canReadInvoice" index="/payment-intents">
          <span>支付意图</span>
        </el-menu-item>
        <el-menu-item v-if="canReadInvoice" index="/manual-review-cases">
          <span>人工复核</span>
        </el-menu-item>
        <el-menu-item v-if="canReadWallet" index="/wallets">
          <span>收款钱包</span>
        </el-menu-item>
        <el-menu-item v-if="canReadAudit" index="/audit-logs">
          <span>审计日志</span>
        </el-menu-item>
        <el-sub-menu v-if="canReadSetting" index="rate-pricing">
          <template #title><span>汇率与定价</span></template>
          <el-menu-item index="/currencies"><span>币种</span></el-menu-item>
          <el-menu-item index="/chain-assets"><span>链上资产</span></el-menu-item>
          <el-menu-item index="/rate-pairs"><span>汇率对配置</span></el-menu-item>
          <el-menu-item index="/rate-sources"><span>汇率来源</span></el-menu-item>
          <el-menu-item index="/rate-quotes"><span>汇率报价台账</span></el-menu-item>
          <el-menu-item index="/rate-provider-pair-configs"><span>采集器配对配置</span></el-menu-item>
          <el-menu-item index="/rate-provider-endpoints"><span>采集器端点</span></el-menu-item>
          <el-menu-item index="/rate-provider-runtime-states"><span>采集器运行时状态</span></el-menu-item>
          <el-menu-item index="/rate-observations"><span>汇率观测</span></el-menu-item>
          <el-menu-item index="/quote-candidates"><span>报价候选</span></el-menu-item>
        </el-sub-menu>
        <el-sub-menu v-if="canReadSetting" index="ops-forensics">
          <template #title><span>运维取证</span></template>
          <el-menu-item index="/reconciliation-findings"><span>对账发现</span></el-menu-item>
          <el-menu-item index="/webhook-deliveries"><span>Webhook 投递</span></el-menu-item>
          <el-menu-item index="/webhook-delivery-attempts"><span>Webhook 投递尝试</span></el-menu-item>
          <el-menu-item index="/webhook-verification-attempts"><span>Webhook 验证尝试</span></el-menu-item>
          <el-menu-item index="/orphan-transactions"><span>孤儿链上交易</span></el-menu-item>
        </el-sub-menu>
        <el-sub-menu v-if="canReadSetting" index="platform-config">
          <template #title><span>平台配置</span></template>
          <el-menu-item index="/rbac-role-permissions"><span>RBAC 角色权限</span></el-menu-item>
          <el-menu-item index="/system-settings"><span>系统设置</span></el-menu-item>
        </el-sub-menu>
        <el-sub-menu v-if="canReadStore" index="store-policy">
          <template #title><span>店铺策略</span></template>
          <el-menu-item index="/store-allowed-origins"><span>店铺允许来源</span></el-menu-item>
          <el-menu-item index="/store-ip-rules"><span>店铺 IP 规则</span></el-menu-item>
          <el-menu-item index="/amount-suffix-policies"><span>金额后缀策略</span></el-menu-item>
          <el-menu-item index="/amount-allocation-buckets"><span>金额分配桶</span></el-menu-item>
        </el-sub-menu>
      </el-menu>
    </el-aside>

    <el-container>
      <el-header class="shell__header">
        <div class="shell__scope">
          <el-tag size="small" type="info" effect="plain">{{ scopeLabel }}范围</el-tag>
        </div>
        <div class="shell__user">
          <span class="shell__username">{{ username }}</span>
          <el-button :loading="loggingOut" text type="primary" @click="onLogout">退出</el-button>
        </div>
      </el-header>

      <el-main class="shell__main">
        <router-view />
      </el-main>
    </el-container>
  </el-container>
</template>

<style scoped>
.shell {
  height: 100vh;
}
.shell__aside {
  display: flex;
  flex-direction: column;
  border-right: 1px solid var(--el-border-color-light);
  background: var(--el-bg-color);
}
.shell__brand {
  height: 60px;
  display: flex;
  align-items: center;
  padding: 0 20px;
  font-weight: 600;
  font-size: 15px;
  border-bottom: 1px solid var(--el-border-color-light);
}
.shell__menu {
  flex: 1;
  border-right: none;
}
.shell__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--el-border-color-light);
  background: var(--el-bg-color);
}
.shell__user {
  display: flex;
  align-items: center;
  gap: 12px;
}
.shell__username {
  font-size: 13px;
  color: var(--el-text-color-regular);
}
.shell__main {
  background: var(--el-bg-color-page);
}
</style>
