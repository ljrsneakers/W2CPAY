<script setup lang="ts">
import { useRouter } from 'vue-router'

const router = useRouter()
</script>

<template>
  <el-result class="not-found" icon="warning" title="404 页面不存在" sub-title="您访问的页面不存在或已被移动。">
    <template #extra>
      <el-button type="primary" @click="router.replace({ name: 'dashboard' })">返回概览</el-button>
    </template>
  </el-result>
</template>

<style scoped>
.not-found {
  padding-top: 8vh;
}
</style>
