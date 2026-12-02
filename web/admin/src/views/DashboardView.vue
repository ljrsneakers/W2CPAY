<script setup lang="ts">
import { computed } from 'vue'

import { useAuthStore } from '@/stores/auth'

// Placeholder overview. Intentionally shows only identity/RBAC facts already
// loaded from /me — no business metrics until the P1 data endpoints are wired.
const auth = useAuthStore()

const username = computed(() => auth.username || '—')
const scope = computed(() => (auth.hasPlatformScope ? 'PLATFORM（平台）' : 'MERCHANT（商户）'))
const roleCodes = computed(() => auth.me?.roles.map((role) => role.code) ?? [])
const permissionCount = computed(() => auth.permissionCodes.length)
</script>

<template>
  <div class="dashboard">
    <h2 class="dashboard__title">概览</h2>
    <el-alert
      class="dashboard__note"
      title="基础设施骨架已就绪，业务页面尚未接入。"
      type="info"
      :closable="false"
      show-icon
    />

    <el-row :gutter="16">
      <el-col :xs="24" :sm="12" :md="8">
        <el-card shadow="never">
          <div class="dashboard__label">当前操作员</div>
          <div class="dashboard__value">{{ username }}</div>
        </el-card>
      </el-col>
      <el-col :xs="24" :sm="12" :md="8">
        <el-card shadow="never">
          <div class="dashboard__label">权限范围</div>
          <div class="dashboard__value">{{ scope }}</div>
        </el-card>
      </el-col>
      <el-col :xs="24" :sm="12" :md="8">
        <el-card shadow="never">
          <div class="dashboard__label">已授予权限数</div>
          <div class="dashboard__value">{{ permissionCount }}</div>
        </el-card>
      </el-col>
    </el-row>

    <el-card class="dashboard__roles" shadow="never">
      <div class="dashboard__label">角色</div>
      <div v-if="roleCodes.length" class="dashboard__tags">
        <el-tag v-for="code in roleCodes" :key="code" size="small" effect="plain">{{ code }}</el-tag>
      </div>
      <div v-else class="dashboard__value">—</div>
    </el-card>
  </div>
</template>

<style scoped>
.dashboard__title {
  margin: 0 0 16px;
  font-size: 18px;
  font-weight: 600;
}
.dashboard__note {
  margin-bottom: 20px;
}
.dashboard__label {
  font-size: 12px;
  color: var(--el-text-color-secondary);
  margin-bottom: 6px;
}
.dashboard__value {
  font-size: 18px;
  font-weight: 600;
}
.dashboard__roles {
  margin-top: 16px;
}
.dashboard__tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
</style>
