<script setup lang="ts">
import { useRouter } from 'vue-router'

const router = useRouter()
</script>

<template>
  <el-result
    class="forbidden"
    icon="error"
    title="403 无权访问"
    sub-title="您当前的角色没有访问该页面的权限。如需访问，请联系管理员调整授权。"
  >
    <template #extra>
      <el-button type="primary" @click="router.replace({ name: 'dashboard' })">返回概览</el-button>
    </template>
  </el-result>
</template>

<style scoped>
.forbidden {
  padding-top: 8vh;
}
</style>
