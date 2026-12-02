import {
  createRouter,
  createWebHistory,
  type NavigationGuardNext,
  type RouteLocationNormalized,
  type RouteRecordRaw,
} from 'vue-router'

import { useAuthStore } from '@/stores/auth'
import { Permission } from '@/api/types'

// Route-level access control is expressed in meta:
//   - public:      reachable while unauthenticated (the login page).
//   - permissions: permission codes ALL required to enter (RBAC gate).
//   - scope:       reserved for PLATFORM vs MERCHANT partitioning of nav.
declare module 'vue-router' {
  interface RouteMeta {
    public?: boolean
    permissions?: readonly string[]
    scope?: 'PLATFORM' | 'MERCHANT'
    title?: string
  }
}

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/LoginView.vue'),
    meta: { public: true, title: '登录' },
  },
  {
    path: '/',
    component: () => import('@/layouts/DefaultLayout.vue'),
    children: [
      {
        path: '',
        name: 'dashboard',
        component: () => import('@/views/DashboardView.vue'),
        meta: { title: '概览' },
      },
      {
        path: 'merchants',
        name: 'merchant-list',
        component: () => import('@/views/merchants/MerchantListView.vue'),
        meta: { title: '商户', permissions: [Permission.MerchantRead] },
      },
      {
        path: 'merchants/create',
        name: 'merchant-create',
        component: () => import('@/views/merchants/MerchantCreateView.vue'),
        meta: { title: '创建商户', permissions: [Permission.MerchantWrite] },
      },
      {
        path: 'merchants/:merchantNo',
        name: 'merchant-detail',
        component: () => import('@/views/merchants/MerchantDetailView.vue'),
        meta: { title: '商户详情', permissions: [Permission.MerchantRead] },
      },
      {
        // 店铺列表页：店铺从属于商户，页面内经商户选择器 + ?merchant= 定位商户。
        path: 'stores',
        name: 'store-list',
        component: () => import('@/views/stores/StoreListView.vue'),
        meta: { title: '店铺', permissions: [Permission.StoreRead] },
      },
      {
        // 注意：create 必须先于 :storeNo 声明，避免 "create" 被当作 storeNo 命中。
        path: 'merchants/:merchantNo/stores/create',
        name: 'store-create',
        component: () => import('@/views/stores/StoreCreateView.vue'),
        meta: { title: '创建店铺', permissions: [Permission.StoreWrite] },
      },
      {
        path: 'merchants/:merchantNo/stores/:storeNo',
        name: 'store-detail',
        component: () => import('@/views/stores/StoreDetailView.vue'),
        meta: { title: '店铺详情', permissions: [Permission.StoreRead] },
      },
      {
        path: 'api-keys',
        name: 'api-key-list',
        component: () => import('@/views/api-keys/ApiKeyListView.vue'),
        meta: { title: 'API 密钥', permissions: [Permission.ApiKeyRead] },
      },
      {
        path: 'api-keys/create',
        name: 'api-key-create',
        component: () => import('@/views/api-keys/ApiKeyCreateView.vue'),
        meta: { title: '创建 API 密钥', permissions: [Permission.ApiKeyCreate] },
      },
      {
        // 详情所需的 merchant_no / store_no / key_id 通过 query 传入（密钥归属于门店）。
        path: 'api-keys/detail',
        name: 'api-key-detail',
        component: () => import('@/views/api-keys/ApiKeyDetailView.vue'),
        meta: { title: 'API 密钥详情', permissions: [Permission.ApiKeyRead] },
      },
      {
        // Webhook 端点创建页：写生命周期的 RBAC 为 store.write（后端 permissionWebhookEndpointWrite
        // ="store.write"，并无 webhook.write）。必须先于 :... 动态段/查询页声明以避免路径歧义。
        path: 'webhook-endpoints/create',
        name: 'webhook-endpoint-create',
        component: () => import('@/views/webhooks/WebhookEndpointCreateView.vue'),
        meta: { title: '创建 Webhook 端点', permissions: [Permission.StoreWrite] },
      },
      {
        // Webhook 端点查询/详情页：后端仅有“按 endpoint_no 取单个”只读端点（无列表端点），
        // 范围参数 merchant_no / store_no / endpoint_no 通过 query 传入以支持深链。
        // 进入页只需 webhook.read；页内写操作按钮再按 store.write 单独门控。
        path: 'webhook-endpoints',
        name: 'webhook-endpoint',
        component: () => import('@/views/webhooks/WebhookEndpointView.vue'),
        meta: { title: 'Webhook 端点', permissions: [Permission.WebhookRead] },
      },
      {
        // 发票列表页：发票路由挂在顶层 /invoices（不嵌套在 merchant/store 之下），纯只读。
        path: 'invoices',
        name: 'invoice-list',
        component: () => import('@/views/invoices/InvoiceListView.vue'),
        meta: { title: '发票', permissions: [Permission.InvoiceRead] },
      },
      {
        // 发票详情页：invoice_no 通过路径参数传入（字符集安全，可直接入路径）。
        path: 'invoices/:invoiceNo',
        name: 'invoice-detail',
        component: () => import('@/views/invoices/InvoiceDetailView.vue'),
        meta: { title: '发票详情', permissions: [Permission.InvoiceRead] },
      },
      {
        // 支付意图列表页：顶层 /payment-intents，纯只读监控视图，服务端过滤（后端复用 invoice.read）。
        // 后端仅有 list + export（无单对象详情端点）；行内 current_invoice_no 可深链到发票详情。
        path: 'payment-intents',
        name: 'payment-intent-list',
        component: () => import('@/views/payment-intents/PaymentIntentListView.vue'),
        meta: { title: '支付意图', permissions: [Permission.InvoiceRead] },
      },
      {
        // 人工复核案件列表页：顶层 /manual-review-cases，纯只读队列监控，服务端过滤（后端复用 invoice.read）。
        // 解决/写操作为 owner 门红线，不在前端呈现。列表须先于 :caseNo 动态段声明。
        path: 'manual-review-cases',
        name: 'manual-review-case-list',
        component: () => import('@/views/manual-review-cases/ManualReviewCaseListView.vue'),
        meta: { title: '人工复核', permissions: [Permission.InvoiceRead] },
      },
      {
        // 人工复核案件详情页：case_no 通过路径参数传入（case_ + 32 位小写十六进制，字符集安全）。纯只读。
        path: 'manual-review-cases/:caseNo',
        name: 'manual-review-case-detail',
        component: () => import('@/views/manual-review-cases/ManualReviewCaseDetailView.vue'),
        meta: { title: '人工复核详情', permissions: [Permission.InvoiceRead] },
      },
      {
        // 钱包列表页：钱包从属于商户，页面内经商户选择器 + ?merchant= 定位商户，纯只读。
        path: 'wallets',
        name: 'wallet-list',
        component: () => import('@/views/wallets/WalletListView.vue'),
        meta: { title: '收款钱包', permissions: [Permission.WalletRead] },
      },
      {
        // 钱包详情页：以链上 address 作为公开引用；字符集为 ASCII 字母数字，可直接入路径。
        path: 'merchants/:merchantNo/wallets/:address',
        name: 'wallet-detail',
        component: () => import('@/views/wallets/WalletDetailView.vue'),
        meta: { title: '收款钱包详情', permissions: [Permission.WalletRead] },
      },
      {
        // 审计日志列表页：顶层 /audit-logs（不嵌套在 merchant/store 之下），纯只读，无详情端点。
        path: 'audit-logs',
        name: 'audit-list',
        component: () => import('@/views/audit/AuditListView.vue'),
        meta: { title: '审计日志', permissions: [Permission.AuditRead] },
      },
      // —— 汇率与定价只读族（setting.read）：全局引用/汇率/定价配置与报价台账，纯只读监控，
      // 顶层静态路径无嵌套、无详情端点；游标分页由页内游标栈驱动。——
      {
        path: 'currencies',
        name: 'currency-list',
        component: () => import('@/views/currencies/CurrencyListView.vue'),
        meta: { title: '币种', permissions: [Permission.SettingRead] },
      },
      {
        path: 'chain-assets',
        name: 'chain-asset-list',
        component: () => import('@/views/chain-assets/ChainAssetListView.vue'),
        meta: { title: '链上资产', permissions: [Permission.SettingRead] },
      },
      {
        path: 'rate-pairs',
        name: 'rate-pair-list',
        component: () => import('@/views/rate-pairs/RatePairListView.vue'),
        meta: { title: '汇率对配置', permissions: [Permission.SettingRead] },
      },
      {
        path: 'rate-sources',
        name: 'rate-source-list',
        component: () => import('@/views/rate-sources/RateSourceListView.vue'),
        meta: { title: '汇率来源', permissions: [Permission.SettingRead] },
      },
      {
        path: 'rate-quotes',
        name: 'rate-quote-list',
        component: () => import('@/views/rate-quotes/RateQuoteListView.vue'),
        meta: { title: '汇率报价台账', permissions: [Permission.SettingRead] },
      },
      {
        path: 'rate-provider-pair-configs',
        name: 'rate-provider-pair-config-list',
        component: () => import('@/views/rate-provider-pair-configs/RateProviderPairConfigListView.vue'),
        meta: { title: '采集器配对配置', permissions: [Permission.SettingRead] },
      },
      {
        path: 'rate-provider-endpoints',
        name: 'rate-provider-endpoint-list',
        component: () => import('@/views/rate-provider-endpoints/RateProviderEndpointListView.vue'),
        meta: { title: '采集器端点', permissions: [Permission.SettingRead] },
      },
      {
        path: 'rate-provider-runtime-states',
        name: 'rate-provider-runtime-state-list',
        component: () => import('@/views/rate-provider-runtime-states/RateProviderRuntimeStateListView.vue'),
        meta: { title: '采集器运行时状态', permissions: [Permission.SettingRead] },
      },
      // —— 店铺策略与金额分配只读族（store.read）：反欺诈来源/IP 白名单 + 收款容量取证。——
      {
        path: 'store-allowed-origins',
        name: 'store-allowed-origin-list',
        component: () => import('@/views/store-allowed-origins/StoreAllowedOriginListView.vue'),
        meta: { title: '店铺允许来源', permissions: [Permission.StoreRead] },
      },
      {
        path: 'store-ip-rules',
        name: 'store-ip-rule-list',
        component: () => import('@/views/store-ip-rules/StoreIpRuleListView.vue'),
        meta: { title: '店铺 IP 规则', permissions: [Permission.StoreRead] },
      },
      {
        path: 'amount-suffix-policies',
        name: 'amount-suffix-policy-list',
        component: () => import('@/views/amount-suffix-policies/AmountSuffixPolicyListView.vue'),
        meta: { title: '金额后缀策略', permissions: [Permission.StoreRead] },
      },
      {
        path: 'amount-allocation-buckets',
        name: 'amount-allocation-bucket-list',
        component: () => import('@/views/amount-allocation-buckets/AmountAllocationBucketListView.vue'),
        meta: { title: '金额分配桶', permissions: [Permission.StoreRead] },
      },
      // —— STAGED（cutover 前惰性）app-pool-calls-definer 只读取证台账族（setting.read + 服务端
      // PlatformAllowed 断言）：观测/报价候选/对账发现/webhook 投递·投递尝试。对应迁移 000058/060/061/
      // 062/063 均 > ReleaseSchemaMax=54 且各自 flag 默认关，发布 schema 上路由未挂载 → 端点返回 404，
      // 页面须优雅降级为“尚未启用”空态。顶层静态路径无嵌套、无详情端点，游标分页由页内游标栈驱动。——
      {
        path: 'rate-observations',
        name: 'rate-observation-list',
        component: () => import('@/views/rate-observations/RateObservationListView.vue'),
        meta: { title: '汇率观测', permissions: [Permission.SettingRead] },
      },
      {
        path: 'quote-candidates',
        name: 'quote-candidate-list',
        component: () => import('@/views/quote-candidates/QuoteCandidateListView.vue'),
        meta: { title: '报价候选', permissions: [Permission.SettingRead] },
      },
      {
        path: 'reconciliation-findings',
        name: 'reconciliation-finding-list',
        component: () => import('@/views/reconciliation-findings/ReconciliationFindingListView.vue'),
        meta: { title: '对账发现', permissions: [Permission.SettingRead] },
      },
      {
        path: 'webhook-deliveries',
        name: 'webhook-delivery-list',
        component: () => import('@/views/webhook-deliveries/WebhookDeliveryListView.vue'),
        meta: { title: 'Webhook 投递', permissions: [Permission.SettingRead] },
      },
      {
        path: 'webhook-delivery-attempts',
        name: 'webhook-delivery-attempt-list',
        component: () => import('@/views/webhook-delivery-attempts/WebhookDeliveryAttemptListView.vue'),
        meta: { title: 'Webhook 投递尝试', permissions: [Permission.SettingRead] },
      },
      // —— 第七波 STAGED（cutover 前惰性）app-pool-calls-definer 只读取证台账（同前族：
      // setting.read + 服务端 PlatformAllowed 断言，顶层静态路径、无详情端点、页内游标）。对应
      // 迁移 000064（webhook 验证尝试）/000065（RBAC 角色权限）/000066（系统设置）/000067（孤儿
      // 链上交易）均 > ReleaseSchemaMax=54 且各自 flag 默认关，发布 schema 上路由未挂载 → 端点
      // 返回 404，页面须优雅降级为“尚未启用”空态。——
      {
        path: 'webhook-verification-attempts',
        name: 'webhook-verification-attempt-list',
        component: () => import('@/views/webhook-verification-attempts/WebhookVerificationAttemptListView.vue'),
        meta: { title: 'Webhook 验证尝试', permissions: [Permission.SettingRead] },
      },
      {
        path: 'rbac-role-permissions',
        name: 'rbac-role-permission-list',
        component: () => import('@/views/rbac-role-permissions/RbacRolePermissionListView.vue'),
        meta: { title: 'RBAC 角色权限', permissions: [Permission.SettingRead] },
      },
      {
        path: 'system-settings',
        name: 'system-setting-list',
        component: () => import('@/views/system-settings/SystemSettingListView.vue'),
        meta: { title: '系统设置', permissions: [Permission.SettingRead] },
      },
      {
        path: 'orphan-transactions',
        name: 'orphan-transaction-list',
        component: () => import('@/views/orphan-transactions/OrphanTransactionListView.vue'),
        meta: { title: '孤儿链上交易', permissions: [Permission.SettingRead] },
      },
    ],
  },
  {
    path: '/forbidden',
    name: 'forbidden',
    component: () => import('@/views/ForbiddenView.vue'),
    meta: { title: '无权访问' },
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('@/views/NotFoundView.vue'),
    meta: { title: '页面不存在' },
  },
]

// history base '/admin/' matches the same-origin deployment path and Vite base.
export const router = createRouter({
  history: createWebHistory('/admin/'),
  routes,
})

router.beforeEach(
  async (
    to: RouteLocationNormalized,
    _from: RouteLocationNormalized,
    next: NavigationGuardNext,
  ) => {
    const auth = useAuthStore()

    // One-time silent session restore from the refresh cookie before any gating.
    await auth.ensureInitialized()

    // Public routes: keep an already-authenticated operator out of /login.
    if (to.meta.public) {
      if (auth.isAuthenticated && to.name === 'login') {
        return next({ name: 'dashboard' })
      }
      return next()
    }

    // Everything else requires a live session; bounce to login preserving intent.
    if (!auth.isAuthenticated) {
      return next({ name: 'login', query: { redirect: to.fullPath } })
    }

    // Route-level RBAC: block entry when any required permission is missing.
    const required = to.meta.permissions ?? []
    if (required.length > 0 && !auth.hasAllPermissions(required)) {
      return next({ name: 'forbidden' })
    }

    return next()
  },
)

router.afterEach((to) => {
  const base = 'W2C Crypto Pay · Admin'
  document.title = to.meta.title ? `${to.meta.title} · ${base}` : base
})
