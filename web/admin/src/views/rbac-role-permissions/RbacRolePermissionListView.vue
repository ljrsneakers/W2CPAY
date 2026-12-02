<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listRbacRolePermissions,
  type RbacRolePermission,
} from '@/api/rbacRolePermissions'
import { messageForApiError, toApiError } from '@/api/errors'
import {
  dash,
  formatDateTime,
  permissionCodesSummary,
  scopeTypeMeta,
  systemRoleMeta,
} from './format'

// RBAC 角色 -> 权限定义模型只读审计视图:纯只读,游标分页(按内部 id DESC、最新优先,游标
// 不透明)。后端仅接受 limit / cursor,无任何服务端过滤维度;无单对象详情端点,故不做行内跳转。
// 每行可展开查看该角色授予的权限明细(code + description)。
//
// **范围边界**:本视图只展示 RBAC 定义模型(角色 code/name/scope_type/is_system + 权限
// code/description),绝不含用户 -> 角色绑定或任何管理员用户身份 —— 那是另一张更敏感的面。
//
// STAGED(未活)感知:本端点由默认关闭的 W2CPAY_RBAC_ROLE_PERMISSION_READ_ENABLED flag
// 门控,且依赖迁移 000065(schema>54,需 000055-057 cutover 后才 apply)。在开关关闭或迁移
// 未落地前,路由未挂载,请求返回 404。此时以平静的空状态 el-alert 提示"尚未启用",不当作
// 错误弹窗打扰运营;其余错误照常走统一错误映射。
const router = useRouter()

const items = ref<RbacRolePermission[]>([])
const loading = ref(false)
const limit = ref(20)

// STAGED 降级标记:命中 404 / 未启用时置真,渲染空状态提示、隐藏表格与翻页。
const notEnabled = ref(false)

// 游标栈:cursors[i] 是加载第 i 页所用的游标(第 0 页为空串表示从头开始)。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listRbacRolePermissions({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
    notEnabled.value = false
  } catch (error) {
    const apiError = toApiError(error)
    // 403:无权访问,跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404 / 未找到:STAGED 端点尚未启用(flag 关或迁移 000065 未落地),优雅降级为空状态。
    if (apiError.status === 404 || apiError.code === 'RESOURCE_NOT_FOUND') {
      notEnabled.value = true
      items.value = []
      nextCursor.value = ''
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    loading.value = false
  }
}

function reloadFromStart(): void {
  cursors.value = ['']
  pageIndex.value = 0
  nextCursor.value = ''
  void load('')
}

function onLimitChange(): void {
  reloadFromStart()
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

onMounted(() => {
  reloadFromStart()
})
</script>

<template>
  <div class="rrp-list">
    <div class="rrp-list__head">
      <h2 class="rrp-list__title">RBAC 角色权限矩阵</h2>
    </div>

    <el-alert
      v-if="notEnabled"
      class="rrp-list__notice"
      type="info"
      :closable="false"
      show-icon
      title="此功能尚未启用（需后端开启只读开关后可用）"
      description="RBAC 角色 -> 权限只读审计接口尚未上线：需在数据库完成迁移升级并开启只读开关后方可查看。"
    />

    <template v-else>
      <el-alert
        class="rrp-list__scope-note"
        type="info"
        :closable="false"
        show-icon
        title="仅展示角色 -> 权限定义模型"
        description="此视图仅列出平台角色及其被授予的权限（定义模型），不包含任何用户 -> 角色绑定或管理员用户身份信息。"
      />

      <div class="rrp-list__toolbar">
        <div class="rrp-list__toolbar-right">
          <span class="rrp-list__limit-label">每页</span>
          <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="loading" :data="items" border stripe row-key="role_code">
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="rrp-list__grants">
              <el-table
                v-if="row.permissions && row.permissions.length"
                :data="row.permissions"
                border
                size="small"
                row-key="permission_code"
              >
                <el-table-column prop="permission_code" label="权限代码" min-width="200" show-overflow-tooltip />
                <el-table-column label="权限描述" min-width="320" show-overflow-tooltip>
                  <template #default="scoped">{{ dash(scoped.row.permission_description) }}</template>
                </el-table-column>
              </el-table>
              <el-empty v-else description="该角色尚未授予任何权限" :image-size="60" />
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="role_code" label="角色代码" min-width="180" show-overflow-tooltip />
        <el-table-column prop="role_name" label="角色名称" min-width="160" show-overflow-tooltip />
        <el-table-column label="范围" width="100">
          <template #default="{ row }">
            <el-tag :type="scopeTypeMeta(row.scope_type).type" effect="plain">
              {{ scopeTypeMeta(row.scope_type).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="类型" width="110">
          <template #default="{ row }">
            <el-tag :type="systemRoleMeta(row.is_system).type" effect="plain">
              {{ systemRoleMeta(row.is_system).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="permission_count" label="权限数" width="90" align="right" />
        <el-table-column label="权限（代码）" min-width="280" show-overflow-tooltip>
          <template #default="{ row }">{{ permissionCodesSummary(row.permissions) }}</template>
        </el-table-column>
        <el-table-column label="创建时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="更新时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无数据" />
        </template>
      </el-table>

      <div class="rrp-list__pager">
        <span class="rrp-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.rrp-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.rrp-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.rrp-list__notice {
  margin-bottom: 12px;
}
.rrp-list__scope-note {
  margin-bottom: 12px;
}
.rrp-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.rrp-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rrp-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.rrp-list__grants {
  padding: 8px 16px;
}
.rrp-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.rrp-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
