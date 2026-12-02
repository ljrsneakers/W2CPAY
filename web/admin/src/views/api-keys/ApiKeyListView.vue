<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listApiKeys, type ApiKeyMetadata } from '@/api/apiKeys'
import { messageForApiError, toApiError } from '@/api/errors'
import { Permission } from '@/api/types'
import { useAuthStore } from '@/stores/auth'
import {
  apiKeyPermissionLabel,
  apiKeyStatusMeta,
  formatDateTime,
  isApiKeyExpired,
  isLikelyMerchantNo,
  isLikelyStoreNo,
} from './format'

// API 密钥列表：密钥归属于具体门店，故先指定“商户编号 + 门店编号”作为查询范围，
// 再游标分页列出该门店下的密钥。列表只展示非敏感标识（key_id / 指纹 / 状态等）。
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const canCreate = computed(() => auth.hasAllPermissions([Permission.ApiKeyCreate]))

// 查询范围（可由 URL query 预填，便于深链）。
const scope = reactive({
  merchantNo: typeof route.query.merchant_no === 'string' ? route.query.merchant_no : '',
  storeNo: typeof route.query.store_no === 'string' ? route.query.store_no : '',
})

const items = ref<ApiKeyMetadata[]>([])
const loading = ref(false)
const loaded = ref(false)
const limit = ref(20)

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

const scopeValid = computed(
  () => isLikelyMerchantNo(scope.merchantNo.trim()) && isLikelyStoreNo(scope.storeNo.trim()),
)

async function load(cursor: string): Promise<void> {
  const merchantNo = scope.merchantNo.trim()
  const storeNo = scope.storeNo.trim()
  loading.value = true
  try {
    const page = await listApiKeys({
      merchantNo,
      storeNo,
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
    loaded.value = true
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    loading.value = false
  }
}

function reloadFromStart(): void {
  if (!scopeValid.value) {
    ElMessage.warning('请填写合法的商户编号（m_…）与门店编号（s_…）')
    return
  }
  // 把当前范围同步到 URL query，便于深链与刷新。
  void router.replace({
    name: 'api-key-list',
    query: { merchant_no: scope.merchantNo.trim(), store_no: scope.storeNo.trim() },
  })
  cursors.value = ['']
  pageIndex.value = 0
  nextCursor.value = ''
  void load('')
}

function onLimitChange(): void {
  if (loaded.value) {
    reloadFromStart()
  }
}

function onNext(): void {
  if (!hasNext.value) {
    return
  }
  if (pageIndex.value === cursors.value.length - 1) {
    cursors.value.push(nextCursor.value)
  }
  pageIndex.value += 1
  void load(cursors.value[pageIndex.value])
}

function onPrev(): void {
  if (!hasPrev.value) {
    return
  }
  pageIndex.value -= 1
  void load(cursors.value[pageIndex.value])
}

function openDetail(item: ApiKeyMetadata): void {
  void router.push({
    name: 'api-key-detail',
    query: { merchant_no: item.merchant_no, store_no: item.store_no, key_id: item.key_id },
  })
}

function openCreate(): void {
  void router.push({
    name: 'api-key-create',
    query: { merchant_no: scope.merchantNo.trim(), store_no: scope.storeNo.trim() },
  })
}

function permissionsText(permissions: string[]): string {
  if (!permissions.length) {
    return '—'
  }
  return permissions.map(apiKeyPermissionLabel).join('、')
}

onMounted(() => {
  // 深链带入完整范围时自动查询。
  if (scopeValid.value) {
    reloadFromStart()
  }
})
</script>

<template>
  <div class="api-key-list">
    <div class="api-key-list__head">
      <h2 class="api-key-list__title">API 密钥</h2>
      <el-button v-if="canCreate" type="primary" :disabled="!scopeValid" @click="openCreate">
        创建密钥
      </el-button>
    </div>

    <el-card shadow="never" class="api-key-list__scope">
      <div class="api-key-list__scope-row">
        <el-input
          v-model="scope.merchantNo"
          class="api-key-list__scope-input"
          placeholder="商户编号 m_…"
          clearable
          @keyup.enter="reloadFromStart"
        />
        <el-input
          v-model="scope.storeNo"
          class="api-key-list__scope-input"
          placeholder="门店编号 s_…"
          clearable
          @keyup.enter="reloadFromStart"
        />
        <el-button type="primary" :loading="loading" @click="reloadFromStart">查询</el-button>
        <div class="api-key-list__scope-right">
          <span class="api-key-list__limit-label">每页</span>
          <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
        </div>
      </div>
      <div class="api-key-list__scope-tip">
        API 密钥归属于具体门店，请先指定商户与门店编号再查询。
      </div>
    </el-card>

    <el-table
      v-if="loaded"
      v-loading="loading"
      :data="items"
      border
      stripe
      row-key="key_id"
      @row-click="(row: ApiKeyMetadata) => openDetail(row)"
    >
      <el-table-column prop="key_id" label="密钥标识（key_id）" min-width="240" show-overflow-tooltip />
      <el-table-column label="指纹" min-width="130">
        <template #default="{ row }">
          <span class="api-key-list__mono">{{ row.secret_fingerprint }}</span>
        </template>
      </el-table-column>
      <el-table-column label="状态" width="120">
        <template #default="{ row }">
          <el-tag :type="apiKeyStatusMeta(row.status).type" effect="plain">
            {{ apiKeyStatusMeta(row.status).label }}
          </el-tag>
          <el-tag
            v-if="row.status === 'ACTIVE' && isApiKeyExpired(row.expires_at)"
            class="api-key-list__expired"
            type="info"
            effect="plain"
            size="small"
          >
            已过期
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="权限" min-width="150">
        <template #default="{ row }">{{ permissionsText(row.permissions) }}</template>
      </el-table-column>
      <el-table-column label="允许 IP" width="110">
        <template #default="{ row }">
          {{ row.allowed_ips.length ? `${row.allowed_ips.length} 条` : '不限制' }}
        </template>
      </el-table-column>
      <el-table-column label="过期时间" min-width="170">
        <template #default="{ row }">
          {{ row.expires_at ? formatDateTime(row.expires_at) : '永不过期' }}
        </template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column label="操作" width="90" fixed="right">
        <template #default="{ row }">
          <el-button text type="primary" @click.stop="openDetail(row as ApiKeyMetadata)">
            查看
          </el-button>
        </template>
      </el-table-column>
      <template #empty>
        <span>该门店下暂无 API 密钥</span>
      </template>
    </el-table>

    <el-empty v-else description="请填写商户与门店编号后点击“查询”" />

    <div v-if="loaded" class="api-key-list__pager">
      <span class="api-key-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.api-key-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.api-key-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.api-key-list__scope {
  margin-bottom: 16px;
}
.api-key-list__scope-row {
  display: flex;
  align-items: center;
  gap: 12px;
}
.api-key-list__scope-input {
  max-width: 260px;
}
.api-key-list__scope-right {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 8px;
}
.api-key-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.api-key-list__scope-tip {
  margin-top: 10px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.api-key-list__mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
  font-size: 12px;
}
.api-key-list__expired {
  margin-left: 6px;
}
.api-key-list :deep(.el-table__row) {
  cursor: pointer;
}
.api-key-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.api-key-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
