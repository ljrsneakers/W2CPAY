<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listSystemSettings,
  type SystemSetting,
} from '@/api/systemSettings'
import { messageForApiError, toApiError } from '@/api/errors'
import {
  formatDateTime,
  formatSettingValue,
  isValueWithheld,
  scopeTypeMeta,
  withheldValueLabel,
} from './format'

// 系统配置台账：纯只读，游标分页（按内部 id DESC、最新优先，游标不透明）。
// 后端仅接受 limit / cursor，无任何服务端过滤维度；无单对象详情端点，故不做行内跳转。
//
// **机密边界**：值在 is_encrypted=true 时为密文，后端一律遮罩为 null 并置 value_withheld；
// 键名命中敏感 denylist 的明文值也同样遮罩。表格对被隐藏的值渲染为占位标签（“已加密，
// 未展示” / “敏感值，未展示”），只显示键存在,值一律不展示。
//
// STAGED（未活）感知：本端点由默认关闭的 W2CPAY_SYSTEM_SETTING_READ_ENABLED flag
// 门控，且依赖迁移 000066（schema>54，需 000055-057 cutover 后才 apply）。在开关关闭
// 或迁移未落地前，路由未挂载，请求返回 404。此时以平静的空状态 el-alert 提示“尚未启用”，
// 不当作错误弹窗打扰运营；其余错误照常走统一错误映射。
const router = useRouter()

const items = ref<SystemSetting[]>([])
const loading = ref(false)
const limit = ref(20)

// STAGED 降级标记：命中 404 / 未启用时置真，渲染空状态提示、隐藏表格与翻页。
const notEnabled = ref(false)

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listSystemSettings({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
    notEnabled.value = false
  } catch (error) {
    const apiError = toApiError(error)
    // 403：无权访问，跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404 / 未找到：STAGED 端点尚未启用（flag 关或迁移 000066 未落地），优雅降级为空状态。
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
  <div class="sys-list">
    <div class="sys-list__head">
      <h2 class="sys-list__title">系统设置</h2>
    </div>

    <el-alert
      v-if="notEnabled"
      class="sys-list__notice"
      type="info"
      :closable="false"
      show-icon
      title="此功能尚未启用（需后端开启只读开关后可用）"
      description="系统配置只读接口尚未上线：需在数据库完成迁移升级并开启只读开关后方可查看。"
    />

    <template v-else>
      <div class="sys-list__toolbar">
        <div class="sys-list__toolbar-right">
          <span class="sys-list__limit-label">每页</span>
          <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="loading" :data="items" border stripe row-key="setting_key">
        <el-table-column label="作用域" width="110">
          <template #default="{ row }">
            <el-tag :type="scopeTypeMeta(row.scope_type).type" effect="plain">
              {{ scopeTypeMeta(row.scope_type).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="setting_key" label="配置键" min-width="240" show-overflow-tooltip />
        <el-table-column label="加密" width="90" align="center">
          <template #default="{ row }">
            <el-tag :type="row.is_encrypted ? 'danger' : 'info'" effect="plain">
              {{ row.is_encrypted ? '是' : '否' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="值" min-width="280" show-overflow-tooltip>
          <template #default="{ row }">
            <el-tag v-if="isValueWithheld(row)" type="info" effect="plain">
              {{ withheldValueLabel(row) }}
            </el-tag>
            <span v-else>{{ formatSettingValue(row.setting_value) }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="version" label="版本" width="90" align="right" />
        <el-table-column label="更新时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无数据" />
        </template>
      </el-table>

      <div class="sys-list__pager">
        <span class="sys-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.sys-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.sys-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.sys-list__notice {
  margin-bottom: 12px;
}
.sys-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.sys-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.sys-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.sys-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.sys-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
