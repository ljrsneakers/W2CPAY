<script setup lang="ts">
import StepUpDialog from '@/components/StepUpDialog.vue'

// Root shell: the routed view plus the single shared step-up (TOTP) modal, which
// any high-risk write can drive via withStepUp() -> promptForStepUpCode.
</script>

<template>
  <router-view />
  <StepUpDialog />
</template>
