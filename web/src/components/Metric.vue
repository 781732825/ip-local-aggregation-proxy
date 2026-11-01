<script setup lang="ts">
// Small presentational pieces shared by the pages. They exist so the pages do not
// each invent their own empty state / status pill / confirm wording -- the project
// has been bitten before by one page saying "已生效" while another says "需要重启"
// for the same condition.

withDefaults(
  defineProps<{
    label: string
    value?: string | number
    sub?: string
    tone?: 'default' | 'ok' | 'warn' | 'danger' | 'primary'
  }>(),
  { tone: 'default' },
)
</script>

<template>
  <div class="metric">
    <div class="metric-label">{{ label }}</div>
    <div
      class="metric-value"
      :class="{
        'text-ok': tone === 'ok',
        'text-warn': tone === 'warn',
        'text-danger': tone === 'danger',
        'text-primary': tone === 'primary',
      }"
    >
      <slot>{{ value }}</slot>
    </div>
    <div v-if="sub" class="metric-sub">{{ sub }}</div>
  </div>
</template>
