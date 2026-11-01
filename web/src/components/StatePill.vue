<script setup lang="ts">
// State pills. Every state string the backend produces has a single colour and a
// single Chinese label here, so "disabled" cannot look like "removed" on one page
// and like "error" on another.
const props = defineProps<{ state: string }>()

const MAP: Record<string, { text: string; cls: string }> = {
  ok: { text: '正常', cls: 'bg-ok-soft text-ok' },
  fresh: { text: '未验证', cls: 'bg-primary-soft text-primary' },
  bad: { text: '异常', cls: 'bg-danger-soft text-danger' },
  disabled: { text: '已禁用', cls: 'bg-warn-soft text-warn' },
  removed: { text: '回收站', cls: 'bg-panel-2 text-muted' },
  running: { text: '运行中', cls: 'bg-ok-soft text-ok' },
  stopped: { text: '已停止', cls: 'bg-panel-2 text-muted' },
  error: { text: '异常', cls: 'bg-danger-soft text-danger' },
  unsupported: { text: '不可用', cls: 'bg-panel-2 text-muted' },
  include: { text: '劫持', cls: 'bg-primary-soft text-primary' },
  exclude: { text: '排除', cls: 'bg-warn-soft text-warn' },
}

const view = () => MAP[props.state] ?? { text: props.state || '—', cls: 'bg-panel-2 text-muted' }
</script>

<template>
  <span class="tag" :class="view().cls">{{ view().text }}</span>
</template>
