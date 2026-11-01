<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { useMessage } from 'naive-ui'
import { api } from '@/api/client'
import { link } from '@/api/link'

const message = useMessage()

interface Line {
  ts: string
  level: string
  msg: string
  // Monotonic id assigned by the server. Used to drop duplicates: a reconnect can overlap
  // with lines that already arrived, and a duplicated log line is a real problem for
  // anyone copying or exporting the view.
  seq?: number
}

const lines = ref<Line[]>([])
const keyword = ref('')
const level = ref('all')
const autoScroll = ref(true)
const connected = ref(false)
const box = ref<HTMLDivElement | null>(null)

const LEVELS = [
  { value: 'all', label: '全部级别' },
  { value: 'DEBUG', label: 'DEBUG' },
  { value: 'INFO', label: 'INFO' },
  { value: 'WARN', label: 'WARN' },
  { value: 'ERROR', label: 'ERROR' },
]

const filtered = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  return lines.value.filter((l) => {
    if (level.value !== 'all' && l.level.toUpperCase() !== level.value) return false
    if (kw && !l.msg.toLowerCase().includes(kw)) return false
    return true
  })
})

function levelClass(l: string): string {
  switch (l.toUpperCase()) {
    case 'ERROR':
      return 'text-danger'
    case 'WARN':
    case 'WARNING':
      return 'text-warn'
    case 'DEBUG':
      return 'text-muted'
    default:
      return 'text-ok'
  }
}

function fmtTime(ts: string) {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(
    d.getSeconds(),
  ).padStart(2, '0')}.${String(d.getMilliseconds()).padStart(3, '0')}`
}

// Highest seq already rendered. Reset by loadHistory, which replaces the whole list.
let lastSeq = 0
let offLogs: (() => void) | null = null

// The log tail rides the same socket as everything else.
//
// It used to be an EventSource with its own reconnect loop, its own Last-Event-ID handling and
// its own absolute write deadline in the server. All three existed because SSE is a second
// transport; on a WebSocket the ring's subscription channel is the whole mechanism.
function connect() {
  offLogs?.()
  offLogs = link.subscribe('logs', (data: any) => {
    const line = data as Line
    if (!line || typeof line.msg !== 'string') return
    // Drop anything at or below the last id we hold. A reconnect replays nothing, but the
    // frame that was in flight when the socket dropped can still arrive twice, and
    // duplicates in a log view are not cosmetic -- they end up in the copy and the export.
    if (typeof line.seq === 'number' && lastSeq > 0 && line.seq <= lastSeq) return
    if (typeof line.seq === 'number') lastSeq = line.seq
    lines.value.push(line)
    // A bounded window: this is a live tail, not an archive. Unbounded growth would
    // eventually make the tab unusable during a long session.
    if (lines.value.length > 3000) lines.value.splice(0, lines.value.length - 3000)
    if (autoScroll.value) void scrollToEnd()
  })
  connected.value = true
}

async function scrollToEnd() {
  await nextTick()
  if (box.value) box.value.scrollTop = box.value.scrollHeight
}

async function loadHistory() {
  try {
    const body = await api.logsHistory()
    lines.value = (body ?? []) as Line[]
    // The history response carries seq too, so keep the high-water mark in step with it.
    // Otherwise a manual refresh would leave lastSeq behind and the live subscription
    // would re-append lines already on screen.
    lastSeq = lines.value.reduce((m, l) => (typeof l.seq === 'number' && l.seq > m ? l.seq : m), 0)
    await scrollToEnd()
  } catch (e: any) {
    message.error(e?.message ?? '读取历史日志失败')
  }
}

function clearView() {
  lines.value = []
}

function exportLogs() {
  const text = filtered.value.map((l) => `${l.ts} [${l.level}] ${l.msg}`).join('\n')
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `ipproxy-logs-${Date.now()}.txt`
  a.click()
  URL.revokeObjectURL(url)
}

onMounted(async () => {
  // Subscribe before reading history, so a line written in between is not lost. The
  // duplicate filter on seq makes the overlap harmless.
  connect()
  await loadHistory()
})
onUnmounted(() => {
  offLogs?.()
  offLogs = null
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1 class="page-title">日志</h1>
        <p class="page-sub">
          实时推送，保留最近 3000 条。关键字与级别过滤只影响显示，不改变服务端缓存。
        </p>
      </div>
      <div class="flex items-center gap-2">
        <span class="tag" :class="connected ? 'bg-ok-soft text-ok' : 'bg-warn-soft text-warn'">
          {{ connected ? '已连接' : '重连中' }}
        </span>
        <button class="btn text-xs" @click="autoScroll = !autoScroll">
          {{ autoScroll ? '暂停滚动' : '自动滚动' }}
        </button>
      </div>
    </div>

    <div class="card">
      <div class="mb-2.5 flex flex-wrap items-center gap-2">
        <input v-model="keyword" class="input w-72 text-sm" placeholder="搜索关键字…" />
        <select v-model="level" class="input w-auto text-sm">
          <option v-for="l in LEVELS" :key="l.value" :value="l.value">{{ l.label }}</option>
        </select>
        <span class="text-xs text-muted">{{ filtered.length }} 条</span>
        <div class="ml-auto flex gap-1.5">
          <button class="btn text-xs" @click="exportLogs">导出</button>
          <button class="btn text-xs" @click="clearView">清空视图</button>
        </div>
      </div>

      <div
        ref="box"
        class="mono overflow-auto rounded-lg border border-border bg-panel-2 p-3"
        style="height: calc(100vh - 250px); min-height: 320px; font-size: 12.5px; line-height: 1.65"
      >
        <template v-if="filtered.length">
          <div v-for="(l, i) in filtered" :key="i" class="flex gap-2.5">
            <span class="flex-none text-muted">{{ fmtTime(l.ts) }}</span>
            <span class="w-12 flex-none text-[11px]" :class="levelClass(l.level)">{{ l.level }}</span>
            <span class="whitespace-pre-wrap break-all text-text">{{ l.msg }}</span>
          </div>
        </template>
        <div v-else class="py-10 text-center text-xs text-muted">暂无日志</div>
      </div>
    </div>
  </div>
</template>
