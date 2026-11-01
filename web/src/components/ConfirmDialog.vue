<script setup lang="ts">
import { NModal, NButton } from 'naive-ui'

// One confirmation dialog for every destructive action.
//
// It takes an explicit `consequences` list rather than free-form text because the
// buttons that need a confirmation -- deleting a proxy, enabling the driver,
// emptying the recycle bin -- all have consequences that are not obvious from the
// button label, and a generic "确定吗？" would be a formality rather than a safeguard.
defineProps<{
  show: boolean
  title: string
  consequences: string[]
  confirmText?: string
  danger?: boolean
  busy?: boolean
}>()

const emit = defineEmits<{
  (e: 'update:show', v: boolean): void
  (e: 'confirm'): void
}>()
</script>

<template>
  <NModal
    :show="show"
    preset="card"
    :title="title"
    style="max-width: 460px"
    @update:show="emit('update:show', $event)"
  >
    <ul class="mb-1 space-y-1.5 text-sm text-text">
      <li v-for="(c, i) in consequences" :key="i" class="flex gap-2">
        <span class="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-muted" />
        <span>{{ c }}</span>
      </li>
    </ul>
    <template #footer>
      <div class="flex justify-end gap-2">
        <NButton size="small" :disabled="busy" @click="emit('update:show', false)">取消</NButton>
        <NButton
          size="small"
          :type="danger ? 'error' : 'primary'"
          :loading="busy"
          @click="emit('confirm')"
        >
          {{ confirmText || '确定' }}
        </NButton>
      </div>
    </template>
  </NModal>
</template>
