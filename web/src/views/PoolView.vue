<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { NTabs, NTabPane, NModal, NSpin, NProgress, useMessage } from 'naive-ui'
import Metric from '@/components/Metric.vue'
import StatePill from '@/components/StatePill.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import { useLiveStore } from '@/stores/live'
import { link } from '@/api/link'
import {
  api,
  type SelfTestResult,
  type FixedRow,
  type ImportPreview,
  type CheckProgress,
  type CheckResultView,
} from '@/api/client'

const live = useLiveStore()
const message = useMessage()

// The check policy is read rather than hard-coded here: the sentence under the buttons
// tells the operator what will happen to a failing proxy, and a number typed into the
// template would keep claiming "3 times" after they changed it to 5.
const checkPolicy = ref({
  fail_threshold: 3,
  cooldownText: '30 分钟',
  removalText: '停用',
})

function humanDuration(secs: number): string {
  if (!Number.isFinite(secs) || secs <= 0) return '不等待'
  if (secs % 3600 === 0) return `${secs / 3600} 小时`
  if (secs % 60 === 0) return `${secs / 60} 分钟`
  return `${secs} 秒`
}

const removalLabels: Record<string, string> = {
  soft: '停用',
  recycle: '移入回收站',
  hard: '直接删除',
}

async function loadCheckPolicy() {
  try {
    const s = await api.settings()
    checkPolicy.value = {
      fail_threshold: s.check.fail_threshold,
      cooldownText: humanDuration(s.check.cooldown_secs),
      removalText: removalLabels[s.fixed.removal_mode] ?? s.fixed.removal_mode,
    }
  } catch {
    // The sentence falls back to the defaults above; a failed settings read must not
    // stop the page from working.
  }
}

const tab = ref<'dynamic' | 'fixed'>('fixed')

// ---- availability banner ---- //
//
// Read from the pool snapshot the poller already fetches, rather than deriving it in
// the browser from fresh/bad counts: the mode rules decide what counts as available
// (a full dynamic pool is worth nothing in fixed_only), and duplicating that logic
// here would drift from the pool the moment either side changed.
interface RefillStatus {
  usable: number
  low_watermark: number
  empty: boolean
  fetching: boolean
  next_allowed_in_ms: number
  skip_reason: string
  degraded: boolean
}
interface AvailabilityBlock {
  availability?: string
  refill?: RefillStatus
}
const availability = computed<AvailabilityBlock>(() => {
  const p = live.overview?.pool as AvailabilityBlock | undefined
  return p ?? {}
})

// skipReasonText turns the backend's machine-readable reason into something an
// operator can act on. Returning the raw token would be worse than nothing: it looks
// like a value someone is supposed to understand.
const skipReasonText = computed(() => {
  const r = availability.value.refill
  if (!r) return ''
  switch (r.skip_reason) {
    case 'no_sources':
      return '没有任何启用的提取源，动态池无法补充。到「设置 → 提取源」填一个。'
    case 'fixed_only':
      // Its own case, not a branch inside no_sources. RefillStatus emits fixed_only
      // before it ever looks at sources, so an empty 仅固定 pool reports fixed_only --
      // and an unhandled code falls through to the default '' , which is exactly the
      // "banner with a title and no reason" this switch exists to prevent. The next
      // step is on this page, not in the extraction settings, so it must not point
      // there.
      return '当前是「仅固定」模式，固定池为空。请在下方「固定」标签页导入或粘贴代理。'
    case 'degraded':
      return '提取接口连续失败，已停止重试。检查提取源地址、白名单和账户余额。'
    case 'fetching':
      return '正在补货，稍等几秒。'
    case 'min_interval':
      // RefillStatus only reports min_interval while usable > 0 (Refill bypasses the
      // pacing window for an empty pool), so this describes topping up a pool that
      // still has stock -- not a stalled recovery. Saying "补货被节流，Xs 后重试"
      // reads like the pool is refusing to work.
      return `池里还有可用 IP；下一次补充约 ${(r.next_allowed_in_ms / 1000).toFixed(1)}s 后开始。`
    case 'expiring':
      return '当前批次即将过期，等下一代补上即可。'
    default:
      return ''
  }
})

const showBanner = computed(
  () => availability.value.availability === 'empty' || availability.value.availability === 'degraded',
)
const bannerTone = computed(() =>
  availability.value.availability === 'degraded' ? 'danger' : 'warn',
)
const bannerTitle = computed(() => {
  const r = availability.value.refill
  if (availability.value.availability === 'degraded') return '代理池不可用：提取持续失败'
  if (r?.fetching) return '代理池当前没有可用 IP，正在补货'
  return '代理池当前没有可用 IP'
})

// ---- shared ---- //
const MODES = [
  { value: 'fixed_first', label: '固定优先', hint: '固定池可用就用固定，全部失效才落到动态池' },
  { value: 'dynamic_first', label: '动态优先', hint: '先用短效 IP，动态池空时才用固定池' },
  { value: 'fixed_only', label: '仅固定', hint: '只用你自己的代理，不花一分钱；固定池为空时请求会失败' },
  { value: 'dynamic_only', label: '仅动态', hint: '只用短效 IP；固定池完全不参与' },
] as const

const mode = ref('')
const modeBusy = ref(false)

async function loadMode() {
  try {
    mode.value = (await api.poolMode()).mode
  } catch (e: any) {
    // Reported, not swallowed.
    //
    // This used to be a bare catch with the comment "the selector shows blank; not fatal".
    // The route it called did not exist, so the selector was blank for the whole life of
    // the feature and nothing said why. A blank control the operator cannot explain is
    // worse than an error message.
    message.error(e?.message ?? '读取选池模式失败')
  }
}

// refillNow is the manual escape hatch the banner needs: every reason above is
// something the operator may have just fixed, and waiting for the background loop to
// notice is the one thing they cannot do from this page.
async function refillNow() {
  try {
    await api.refill()
    message.success('已触发提取')
    await live.refreshNow()
  } catch (e: any) {
    message.error(e?.message ?? '提取失败')
  }
}

async function setMode(m: string) {
  modeBusy.value = true
  try {
    await api.setPoolMode(m)
    mode.value = m
    message.success(`已切换到${MODES.find((x) => x.value === m)?.label}`)
    await live.refreshNow()
  } catch (e: any) {
    message.error(e?.message ?? '切换失败')
  } finally {
    modeBusy.value = false
  }
}

// ---- dynamic ---- //
const dynamicEntries = computed(() =>
  (live.overview?.pool?.entries ?? []).filter((e: any) => e.kind !== 'fixed'),
)

async function refill() {
  try {
    await api.refill()
    message.success('已触发提取（提取不计费）')
  } catch (e: any) {
    message.error(e?.message ?? '提取失败')
  }
}

// ---- self test ---- //
//
// Drives one real request through acquire -> upstream -> target and says where it broke.
// The three stages need three different fixes, so a bare "failed" would not be actionable.
const testing = ref(false)
const testResult = ref<SelfTestResult | null>(null)

async function runSelfTest() {
  if (testing.value) return
  testing.value = true
  testResult.value = null
  try {
    const res = await api.selftest(selftestTarget.value.trim() || undefined)
    testResult.value = res
    if (res.ok) {
      message.success(`自检通过：${res.upstream || '直连'} ${res.elapsed_ms}ms`)
    } else {
      message.error(`自检失败（${stageLabel(res.stage)}）：${res.err}`)
    }
  } catch (e: any) {
    message.error(e?.message ?? '自检失败')
  } finally {
    testing.value = false
  }
}

const selftestTarget = ref('')

function stageLabel(stage: string): string {
  switch (stage) {
    case 'acquire':
      return '池里没有可用上游'
    case 'upstream':
      return '上游 IP 不可用'
    case 'origin':
      return '上游可用，目标站返回错误'
    default:
      return '未知阶段'
  }
}

async function rotate() {
  try {
    await api.rotate()
    message.success('下一个连接会换一个新的出口 IP')
  } catch (e: any) {
    message.error(e?.message ?? '切换失败')
  }
}

// ---- fixed ---- //
const rows = ref<FixedRow[]>([])
const loading = ref(false)
const filePath = ref('')
const filter = ref<'all' | 'ok' | 'disabled' | 'removed'>('all')
const selected = ref<Set<string>>(new Set())

const filtered = computed(() =>
  filter.value === 'all' ? rows.value : rows.value.filter((r) => r.state === filter.value),
)

const counts = computed(() => ({
  all: rows.value.length,
  ok: rows.value.filter((r) => r.state === 'ok').length,
  disabled: rows.value.filter((r) => r.state === 'disabled').length,
  removed: rows.value.filter((r) => r.state === 'removed').length,
}))

async function loadFixed() {
  loading.value = true
  try {
    const res = await api.fixedProxies()
    rows.value = res.proxies ?? []
    filePath.value = res.file ?? ''
    // Drop selections for rows that no longer exist, or a "delete selected" would
    // silently include keys the operator cannot see.
    const live = new Set(rows.value.map((r) => r.key))
    selected.value = new Set([...selected.value].filter((k) => live.has(k)))
  } catch (e: any) {
    message.error(e?.message ?? '读取固定池失败')
  } finally {
    loading.value = false
  }
}

function toggle(key: string) {
  const next = new Set(selected.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  selected.value = next
}

function toggleAll() {
  if (selected.value.size === filtered.value.length) selected.value = new Set()
  else selected.value = new Set(filtered.value.map((r) => r.key))
}

// ---- import ---- //
const importOpen = ref(false)
const importText = ref('')
const importScheme = ref('http')
const importHeaderless = ref(false)
const importPreview = ref<ImportPreview | null>(null)
const importing = ref(false)

function openImport() {
  importOpen.value = true
  importPreview.value = null
}

async function previewImport() {
  importing.value = true
  try {
    importPreview.value = await api.importFixed({
      text: importText.value,
      default_scheme: importScheme.value,
      headerless: importHeaderless.value,
      commit: false,
    })
  } catch (e: any) {
    message.error(e?.message ?? '解析失败')
  } finally {
    importing.value = false
  }
}

async function commitImport() {
  importing.value = true
  try {
    const res = await api.importFixed({
      text: importText.value,
      default_scheme: importScheme.value,
      headerless: importHeaderless.value,
      commit: true,
    })
    message.success(
      `导入完成：新增 ${res.added ?? 0}，更新 ${res.updated ?? 0}` +
        (res.errors?.length ? `，${res.errors.length} 行失败` : ''),
    )
    importOpen.value = false
    importText.value = ''
    importPreview.value = null
    await loadFixed()
  } catch (e: any) {
    message.error(e?.message ?? '导入失败')
  } finally {
    importing.value = false
  }
}

// ---- per-row immediate check ---- //
// Keyed by proxy key so only the clicked row shows a spinner and only that row's
// data is replaced -- reloading the table would lose the scroll position, which
// matters with a few hundred entries.
const checkingOne = ref<Set<string>>(new Set())

async function checkOne(row: FixedRow) {
  if (checkingOne.value.has(row.key)) return
  checkingOne.value = new Set(checkingOne.value).add(row.key)
  try {
    const res = await api.checkFixedOne(row.key)
    if (res.ok) {
      message.success(res.restored ? `${row.key} 检测通过，已恢复为可用` : `${row.key} 检测通过`)
    } else {
      message.warning(`${row.key} 检测失败：${res.result.error || '未知原因'}`)
    }
    await loadFixed()
  } catch (e: any) {
    message.error(e?.message ?? '检测失败')
  } finally {
    const next = new Set(checkingOne.value)
    next.delete(row.key)
    checkingOne.value = next
  }
}

// ---- fetch from URL ---- //
const fetchURL = ref('')
const fetchPreview = ref<(ImportPreview & { url?: string; bytes?: number }) | null>(null)
const fetching = ref(false)
const importMode = ref<'paste' | 'url'>('paste')

async function previewFetch() {
  fetching.value = true
  fetchPreview.value = null
  try {
    fetchPreview.value = await api.fetchFixed({
      url: fetchURL.value.trim() || undefined,
      default_scheme: importScheme.value,
      headerless: importHeaderless.value,
      commit: false,
    })
  } catch (e: any) {
    message.error(e?.message ?? '拉取失败')
  } finally {
    fetching.value = false
  }
}

async function commitFetch() {
  fetching.value = true
  try {
    const res = await api.fetchFixed({
      url: fetchURL.value.trim() || undefined,
      default_scheme: importScheme.value,
      headerless: importHeaderless.value,
      commit: true,
    })
    if (!res.ok) {
      // A failed pull comes back as ok:false with the provider's own words.
      message.error((res as any).err ?? '拉取失败')
      return
    }
    message.success(
      `拉取完成：新增 ${res.added ?? 0}，更新 ${res.updated ?? 0}` +
        (res.errors?.length ? `，${res.errors.length} 行失败` : ''),
    )
    importOpen.value = false
    fetchPreview.value = null
    await Promise.all([loadFixed(), loadSettingsForFetch()])
  } catch (e: any) {
    message.error(e?.message ?? '拉取失败')
  } finally {
    fetching.value = false
  }
}

// pullSavedURL is the toolbar's 「重新拉取」: it uses the saved address and commits
// in one step, because the operator already reviewed that feed once.
async function pullSavedURL() {
  if (fetching.value) return
  fetching.value = true
  try {
    const res = await api.fetchFixed({ commit: true })
    if (!res.ok) {
      message.error((res as any).err ?? '拉取失败')
      return
    }
    message.success(`已重新拉取：新增 ${res.added ?? 0}，更新 ${res.updated ?? 0}`)
    await loadFixed()
  } catch (e: any) {
    message.error(e?.message ?? '拉取失败')
  } finally {
    fetching.value = false
  }
}

// savedFetchURL drives whether 「重新拉取」 is shown at all.
const savedFetchURL = ref('')

async function loadSettingsForFetch() {
  try {
    const s = await api.settings()
    savedFetchURL.value = s.fixed.fetch_url ?? ''
    if (!fetchURL.value) fetchURL.value = savedFetchURL.value
  } catch {
    // Optional data: the table renders without it.
  }
}

// ---- check ---- //
const progress = ref<CheckProgress | null>(null)
const checkResults = ref<CheckResultView[]>([])
const checking = ref(false)
const checkDepth = ref<'protocol' | 'tcp'>('protocol')

// Progress arrives on the fixed topic, which the server pushes once a second.
//
// This used to be an 800ms poll driven by a timer the page owned. The subscription replaces
// both the timer and its error path: a dropped response used to silently stop the loop and
// leave the page saying "检测中" forever, whereas a missed push only means the next one is a
// second later.
let offFixed: (() => void) | null = null

function watchProgress() {
  if (offFixed) return
  offFixed = link.subscribe('fixed', (data: any) => {
    if (!data) return
    const p = data.progress as CheckProgress | undefined
    if (p) progress.value = p
    if (data.results) checkResults.value = data.results as CheckResultView[]
    if (data.proxies) rows.value = data.proxies as FixedRow[]

    // Detect the running -> done transition once, rather than recomputing it on every push.
    const wasRunning = checking.value
    if (wasRunning && p && !p.running) {
      checking.value = false
      if (p.done > 0) {
        message.success(`检测完成：成功 ${p.ok}，失败 ${p.failed}`)
      }
    }
  })
}

function unwatchProgress() {
  offFixed?.()
  offFixed = null
}

async function startCheck(scope: 'all' | 'ok' | 'failed' | 'selected') {
  if (scope === 'selected' && selected.value.size === 0) {
    message.warning('先选中要检测的代理')
    return
  }
  checking.value = true
  try {
    await api.checkFixed({ scope, keys: [...selected.value], depth: checkDepth.value })
    message.info('已开始检测，进度在下方显示')
    watchProgress()
    // One immediate read so the bar does not sit empty until the first push.
    const res = await api.checkProgress()
    progress.value = res.progress
    checkResults.value = res.results ?? []
  } catch (e: any) {
    message.error(e?.message ?? '启动检测失败')
    checking.value = false
  }
}

const progressPercent = computed(() => {
  const p = progress.value
  if (!p || !p.total) return 0
  return Math.round((p.done / p.total) * 100)
})

const cancelling = ref(false)

// Aborting keeps every result already recorded: the checker stops scheduling new
// probes and the finished ones stay written. A few hundred entries take minutes, and
// "I have seen enough" should not require killing the process.
async function cancelCheck() {
  if (cancelling.value) return
  cancelling.value = true
  try {
    const res = await api.cancelCheck()
    if (res.cancelled) message.info(res.note)
    else message.info(res.note)
    // Let the poller observe running=false and do its own cleanup, so the
    // completion message and the refresh happen in one place.
  } catch (e: any) {
    message.error(e?.message ?? '中止失败')
  } finally {
    cancelling.value = false
  }
}

// ---- destructive actions ---- //
const confirmState = ref<{
  show: boolean
  title: string
  consequences: string[]
  confirmText: string
  danger: boolean
  run: () => Promise<void>
}>({
  show: false,
  title: '',
  consequences: [],
  confirmText: '确定',
  danger: true,
  run: async () => {},
})
const confirmBusy = ref(false)

function ask(opts: {
  title: string
  consequences: string[]
  confirmText: string
  danger?: boolean
  run: () => Promise<void>
}) {
  confirmState.value = {
    show: true,
    title: opts.title,
    consequences: opts.consequences,
    confirmText: opts.confirmText,
    danger: opts.danger ?? true,
    run: opts.run,
  }
}

async function runConfirm() {
  confirmBusy.value = true
  try {
    await confirmState.value.run()
    confirmState.value.show = false
    await loadFixed()
    await live.refreshNow()
  } catch (e: any) {
    message.error(e?.message ?? '操作失败')
  } finally {
    confirmBusy.value = false
  }
}

function bulkAction(action: 'enable' | 'disable' | 'restore') {
  const keys = [...selected.value]
  if (keys.length === 0) {
    message.warning('先选中条目')
    return
  }
  const verb = { enable: '启用', disable: '禁用', restore: '从回收站恢复' }[action]
  ask({
    title: `${verb} ${keys.length} 个代理`,
    consequences: [
      action === 'disable'
        ? '被禁用的代理留在文件里但不参与选路，可以随时重新启用。'
        : '这些代理会重新参与选路，下一轮检测失败时仍会按策略再次被禁用。',
      `影响 ${keys.length} 个条目。`,
    ],
    confirmText: verb,
    danger: action === 'disable',
    run: async () => {
      await api.fixedAction(action, keys)
      selected.value = new Set()
      message.success(`已${verb} ${keys.length} 个`)
    },
  })
}

function deleteSelected(purge: boolean) {
  const keys = [...selected.value]
  if (keys.length === 0) {
    message.warning('先选中条目')
    return
  }
  ask({
    title: purge ? `彻底删除 ${keys.length} 个代理` : `删除 ${keys.length} 个代理`,
    consequences: [
      '这些代理会从 fixed_proxies.txt 和数据库里一起删除，没有回收站。',
      '如果只是想暂停使用，请选「禁用」——它保留地址，随时能恢复。',
      '要重新使用只能重新导入（账号密码需要重新填写）。',
    ],
    confirmText: '彻底删除',
    run: async () => {
      await api.fixedAction('delete', keys)
      selected.value = new Set()
      message.success(`已删除 ${keys.length} 个`)
    },
  })
}

function deleteOne(row: FixedRow) {
  ask({
    title: '彻底删除这个代理',
    consequences: [
      `${row.key} 会从文件和数据库中一起删除。`,
      '如需保留地址仅暂停使用，请改用「禁用」。',
    ],
    confirmText: '彻底删除',
    run: async () => {
      await api.deleteFixed(row.key)
      message.success('已删除')
    },
  })
}

function enableOne(row: FixedRow) {
  ask({
    title: '重新启用这个代理',
    consequences: [
      `${row.key} 会重新参与选路。`,
      '启用会清零连续失败计数；如果它其实还是失效的，下一轮检测会再次把它禁用。',
    ],
    confirmText: '启用',
    danger: false,
    run: async () => {
      await api.fixedAction('enable', [row.key])
      message.success('已启用')
    },
  })
}

function disableOne(row: FixedRow) {
  ask({
    title: '禁用这个代理',
    consequences: [`${row.key} 会留在文件里但不参与选路，随时可以恢复。`],
    confirmText: '禁用',
    danger: false,
    run: async () => {
      await api.fixedAction('disable', [row.key])
      message.success('已禁用')
    },
  })
}

function tsText(ts: number): string {
  if (!ts) return '—'
  const d = new Date(ts * 1000)
  return `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(
    d.getHours(),
  ).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}

onMounted(async () => {
  await Promise.all([loadMode(), loadFixed(), loadSettingsForFetch(), loadCheckPolicy()])
  try {
    const res = await api.checkProgress()
    progress.value = res.progress
    checkResults.value = res.results ?? []
    // A batch started from another tab (or still running from before this page opened)
    // must attach to the live progress rather than show a frozen bar.
    if (res.progress.running) {
      checking.value = true
      watchProgress()
    }
  } catch {
    /* no check running */
  }
})

onUnmounted(unwatchProgress)
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1 class="page-title">代理池</h1>
        <p class="page-sub">
          动态池从提取源拿短效 IP（按次计费、约 1 分钟失效）；固定池是你自己的长期代理，
          地址和账密存在 <code class="mono text-xs">{{ filePath || 'fixed_proxies.txt' }}</code>。
        </p>
      </div>
    </div>

    <!-- Availability banner.
         A client cannot tell "my proxy is broken" from "the gateway has no IPs" by
         behaviour alone, and the answer differs. Surfacing it here is the only place
         an operator sees it: SOCKS5 has no field to carry a message, and a transparent
         hijack can only close the connection. -->
    <div
      v-if="showBanner"
      class="mb-3 rounded-lg border px-4 py-3"
      :class="
        bannerTone === 'danger'
          ? 'border-danger bg-danger-soft'
          : 'border-warn bg-warn-soft'
      "
    >
      <div class="flex items-start gap-3">
        <div class="flex-1">
          <div class="text-sm font-semibold text-text">{{ bannerTitle }}</div>
          <div v-if="skipReasonText" class="mt-1 text-xs leading-relaxed text-muted">
            {{ skipReasonText }}
          </div>
          <div v-if="availability.refill" class="mt-1 text-xs text-muted">
            可发 {{ availability.refill.usable }} 条（低水位 {{ availability.refill.low_watermark }}）
            <span v-if="availability.refill.degraded"> · 已降级</span>
          </div>
        </div>
        <button class="btn text-xs" @click="refillNow">立即提取</button>
      </div>
    </div>

    <!-- Mode selector: the single most consequential setting on this page. -->
    <div class="card mb-3">
      <div class="mb-2 flex items-baseline justify-between">
        <h2 class="text-sm font-semibold text-text">选路模式</h2>
        <span class="text-xs text-muted">切换立即生效，不影响已建立的连接</span>
      </div>
      <div class="grid grid-cols-2 gap-2 lg:grid-cols-4">
        <button
          v-for="m in MODES"
          :key="m.value"
          class="rounded-lg border px-3 py-2 text-left transition-colors"
          :class="
            mode === m.value
              ? 'border-primary bg-primary-soft'
              : 'border-border bg-panel hover:bg-panel-2'
          "
          :disabled="modeBusy"
          @click="setMode(m.value)"
        >
          <div class="text-sm font-medium" :class="mode === m.value ? 'text-primary' : 'text-text'">
            {{ m.label }}
          </div>
          <div class="mt-0.5 text-[11px] leading-snug text-muted">{{ m.hint }}</div>
        </button>
      </div>
    </div>

    <NTabs v-model:value="tab" type="line" animated>
      <!-- ============ FIXED ============ -->
      <NTabPane name="fixed" :tab="`固定池 (${counts.all})`">
        <div class="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Metric label="总数" :value="counts.all" />
          <Metric label="正常" :value="counts.ok" tone="ok" />
          <Metric label="已禁用" :value="counts.disabled" tone="warn" />
          <Metric label="回收站" :value="counts.removed" />
        </div>

        <div class="mt-3 flex flex-wrap items-center gap-2">
          <button class="btn btn-primary" @click="openImport">导入</button>
          <button
            v-if="savedFetchURL"
            class="btn"
            :disabled="fetching"
            :title="`从 ${savedFetchURL} 重新拉取并合并`"
            @click="pullSavedURL"
          >
            {{ fetching ? '拉取中…' : '重新拉取' }}
          </button>
          <!-- The one HTTP path left.
                 A file download cannot be produced over a WebSocket: the browser needs a
                 URL it can navigate to, with Content-Disposition. Everything else on this
                 page goes through the socket. -->
          <a class="btn" href="/api/fixed/export" download>导出 txt</a>

          <span class="mx-1 h-4 w-px bg-border" />

          <button class="btn" :disabled="checking" @click="startCheck('failed')">
            重新检测失效的
          </button>
          <button class="btn" :disabled="checking" @click="startCheck('ok')">检测全部有效</button>
          <button class="btn" :disabled="checking" @click="startCheck('all')">
            检测全部（含已停用）
          </button>
          <button class="btn" :disabled="checking || selected.size === 0" @click="startCheck('selected')">
            检测选中 ({{ selected.size }})
          </button>
          <p class="mt-1 w-full text-[11px] leading-relaxed text-muted">
            检测结果按「设置 → 固定池失效处理」自动执行：连续失败达到
            <span class="mono">{{ checkPolicy.fail_threshold }}</span> 次就按你选的策略处理。
            检测器自动停用的代理会在
            <span class="mono">{{ checkPolicy.cooldownText }}</span>
            后自动重新检测；<strong>你手动停用的不会被自动恢复</strong>，要恢复请点「启用」。
          </p>

          <div class="ml-auto flex items-center gap-1.5">
            <span class="text-xs text-muted">深度</span>
            <select v-model="checkDepth" class="input w-auto py-1 text-xs">
              <option value="protocol">协议握手（准确）</option>
              <option value="tcp">仅端口（快）</option>
            </select>
          </div>
        </div>

        <div v-if="checking || progress?.running" class="notice info mt-3">
          <div class="flex flex-wrap items-baseline justify-between gap-2">
            <span>
              检测中 {{ progress?.done ?? 0 }} / {{ progress?.total ?? 0 }}，成功
              {{ progress?.ok ?? 0 }}，失败 {{ progress?.failed ?? 0 }}
            </span>
            <div class="flex items-center gap-2">
              <span v-if="progress?.current" class="mono text-xs opacity-70">{{ progress.current }}</span>
              <button
                class="btn text-xs"
                :disabled="cancelling || !progress?.running"
                @click="cancelCheck"
              >
                {{ cancelling ? '中止中…' : '中止检测' }}
              </button>
            </div>
          </div>
          <NProgress
            class="mt-1.5"
            type="line"
            :percentage="progressPercent"
            :height="6"
            :show-indicator="false"
          />
          <div class="mt-1 text-[11px] opacity-80">
            协议深度会对每个代理发起一次真实外连（连到 canary 目标）。这些是你自己的代理，不额外计费。
          </div>
        </div>

        <div class="card mt-3">
          <div class="mb-2 flex flex-wrap items-center gap-2">
            <div class="flex gap-1">
              <button
                v-for="f in [
                  { v: 'all', t: '全部' },
                  { v: 'ok', t: '正常' },
                  { v: 'disabled', t: '已禁用' },
                  { v: 'removed', t: '回收站' },
                ] as const"
                :key="f.v"
                class="rounded px-2 py-1 text-xs"
                :class="
                  filter === f.v ? 'bg-primary-soft font-medium text-primary' : 'text-muted hover:text-text'
                "
                @click="filter = f.v as any"
              >
                {{ f.t }} ({{ counts[f.v] }})
              </button>
            </div>

            <div class="ml-auto flex items-center gap-1.5">
              <button class="btn text-xs" :disabled="selected.size === 0" @click="bulkAction('enable')">
                启用
              </button>
              <button class="btn text-xs" :disabled="selected.size === 0" @click="bulkAction('disable')">
                禁用
              </button>
              <button class="btn text-xs" :disabled="selected.size === 0" @click="bulkAction('restore')">
                恢复
              </button>
              <button class="btn btn-danger text-xs" :disabled="selected.size === 0" @click="deleteSelected(true)">
                删除
              </button>
            </div>
          </div>

          <div v-if="loading" class="py-8"><NSpin size="small" /></div>

          <div v-else-if="filtered.length === 0" class="py-10 text-center">
            <div class="text-sm text-muted">
              {{ counts.all === 0 ? '固定池还是空的' : '这个筛选下没有条目' }}
            </div>
            <div v-if="counts.all === 0" class="mt-1 text-xs text-muted">
              点「导入」粘贴代理列表。支持 URL、host:port、JSON、CSV 多种格式。
            </div>
          </div>

          <div v-else class="overflow-x-auto">
            <table class="table">
              <thead>
                <tr>
                  <th class="w-8">
                    <input
                      type="checkbox"
                      :checked="selected.size === filtered.length && filtered.length > 0"
                      @change="toggleAll"
                    />
                  </th>
                  <th>代理</th>
                  <th>状态</th>
                  <th>连续失败</th>
                  <th>延迟</th>
                  <th>最近检测</th>
                  <th>错误</th>
                  <th class="w-32"></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="r in filtered" :key="r.key">
                  <td>
                    <input
                      type="checkbox"
                      :checked="selected.has(r.key)"
                      @change="toggle(r.key)"
                    />
                  </td>
                  <td>
                    <div class="mono text-xs text-text">{{ r.key }}</div>
                    <div v-if="r.has_auth" class="text-[11px] text-muted">
                      需要认证<span v-if="r.user"> · {{ r.user }}</span>
                    </div>
                  </td>
                  <td><StatePill :state="r.state" /></td>
                  <td class="mono text-xs">{{ r.fails_consecutive }}</td>
                  <td class="mono text-xs">{{ r.latency_ms ? `${r.latency_ms} ms` : '—' }}</td>
                  <td class="mono text-xs">{{ tsText(r.checked_at) }}</td>
                  <td class="max-w-[240px] truncate text-xs text-muted" :title="r.last_error">
                    {{ r.last_error || '—' }}
                  </td>
                  <td class="text-right">
                    <button
                      class="btn px-2 py-0.5 text-xs"
                      :disabled="checkingOne.has(r.key)"
                      :title="'立即检测（通过则自动恢复为可用）'"
                      @click="checkOne(r)"
                    >
                      {{ checkingOne.has(r.key) ? '检测中…' : '测' }}
                    </button>
                    <button
                      v-if="r.state === 'ok'"
                      class="btn ml-1 px-2 py-0.5 text-xs"
                      @click="disableOne(r)"
                    >
                      禁用
                    </button>
                    <button v-else class="btn ml-1 px-2 py-0.5 text-xs" @click="enableOne(r)">
                      启用
                    </button>
                    <button class="ml-1 px-1.5 py-0.5 text-xs text-danger hover:underline" @click="deleteOne(r)">
                      删除
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </NTabPane>

      <!-- ============ DYNAMIC ============ -->
      <NTabPane name="dynamic" :tab="`动态池 (${dynamicEntries.length})`">
        <div class="mb-3 flex flex-wrap items-center gap-2">
          <button class="btn btn-primary" @click="refill">立即提取</button>
          <button class="btn" @click="rotate">换出口 IP</button>
          <button class="btn" :disabled="testing" @click="runSelfTest">
            {{ testing ? '自检中…' : '自检一次' }}
          </button>
          <input
            v-model="selftestTarget"
            class="input mono w-56 text-xs"
            placeholder="目标（默认 httpbin.org/ip）"
          />
          <span class="text-xs text-muted">提取本身不计费，只有经代理发出请求才算</span>
        </div>

        <div v-if="testResult" class="card mb-3 py-3 text-xs">
          <div class="flex flex-wrap items-baseline gap-x-4 gap-y-1">
            <span :class="testResult.ok ? 'text-ok' : 'text-danger'">
              {{ testResult.ok ? '通过' : '失败' }}
            </span>
            <span class="text-muted">
              上游
              <span class="mono">{{ testResult.upstream || '直连（未走代理）' }}</span>
            </span>
            <span class="text-muted">耗时 <span class="mono">{{ testResult.elapsed_ms }}ms</span></span>
            <span v-if="testResult.status_code" class="text-muted">
              目标返回 <span class="mono">{{ testResult.status_code }}</span>
            </span>
            <span class="text-muted">计费 <span class="mono">{{ testResult.cost }}</span> 次</span>
          </div>
          <div v-if="testResult.err" class="mt-1 text-danger">
            {{ stageLabel(testResult.stage) }}：{{ testResult.err }}
          </div>
          <div v-if="testResult.direct" class="mt-1 text-warn">
            这次请求是直连发出的，没有经过任何代理——它证明你的网络通，不证明代理池可用。
          </div>
          <div v-if="testResult.body_preview" class="mono mt-1 break-all text-[11px] text-muted">
            {{ testResult.body_preview }}
          </div>
        </div>

        <div v-if="dynamicEntries.length === 0" class="card py-10 text-center">
          <div class="text-sm text-muted">动态池为空</div>
          <div class="mt-1 text-xs text-muted">
            到「设置 → 提取源」配置提取接口，或把选路模式改成「仅固定」。
          </div>
        </div>

        <div v-else class="card overflow-x-auto">
          <table class="table">
            <thead>
              <tr>
                <th>地址</th>
                <th>协议</th>
                <th>状态</th>
                <th>失败</th>
                <th>延迟</th>
                <th>来源</th>
                <th>过期</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="e in dynamicEntries" :key="e.key">
                <td class="mono text-xs">{{ e.addr }}</td>
                <td class="text-xs">{{ e.scheme }}</td>
                <td><StatePill :state="e.state" /></td>
                <td class="mono text-xs">{{ e.fails }}</td>
                <td class="mono text-xs">{{ e.latency_ms ? `${e.latency_ms} ms` : '—' }}</td>
                <td class="text-xs text-muted">{{ e.source }}</td>
                <td class="mono text-xs">{{ e.expires_in_secs >= 0 ? `${e.expires_in_secs}s` : '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </NTabPane>
    </NTabs>

    <!-- Import dialog -->
    <NModal
      v-model:show="importOpen"
      preset="card"
      title="导入固定代理"
      style="max-width: 760px"
    >
      <div class="space-y-3">
        <div class="flex flex-wrap items-center gap-2">
          <div class="flex rounded-lg border border-border p-0.5">
            <button
              class="rounded-md px-2.5 py-1 text-xs"
              :class="importMode === 'paste' ? 'bg-primary text-primary-fg' : 'text-muted'"
              @click="importMode = 'paste'"
            >
              粘贴文本
            </button>
            <button
              class="rounded-md px-2.5 py-1 text-xs"
              :class="importMode === 'url' ? 'bg-primary text-primary-fg' : 'text-muted'"
              @click="importMode = 'url'"
            >
              从 URL 拉取
            </button>
          </div>
          <span class="text-xs text-muted">默认协议</span>
          <select v-model="importScheme" class="input w-auto py-1 text-xs">
            <option value="http">http</option>
            <option value="socks5">socks5</option>
          </select>
          <label class="flex items-center gap-1.5 text-xs text-muted">
            <input v-model="importHeaderless" type="checkbox" />
            不是 CSV 表头（按 ip,port 顺序）
          </label>
        </div>

        <template v-if="importMode === 'paste'">
          <textarea
            v-model="importText"
            class="input mono h-40 resize-y text-xs"
            placeholder="http://1.2.3.4:8080
http://user:pass@1.2.3.4:8080
socks5://user:pass@5.6.7.8:1080
1.2.3.4:8080

也支持 JSON 数组和带表头的 CSV：ip,port,scheme,username,password"
          />
        </template>

        <template v-else>
          <div>
            <label class="mb-1 block text-xs text-muted">
              拉取地址
              <span v-if="savedFetchURL" class="ml-1">（已保存的地址会预填）</span>
            </label>
            <input
              v-model="fetchURL"
              class="input mono text-xs"
              placeholder="https://example.com/proxies.txt?token=..."
            />
            <p class="mt-1 text-[11px] leading-relaxed text-muted">
              按上面选的「默认协议」解析，格式与粘贴导入相同（纯文本 / JSON 数组 / CSV）。
              导入只新增和更新，<strong>不会删除</strong>本地已有的代理——一次拉取失败不该清空池子。
            </p>
          </div>
          <div class="flex items-center gap-2">
            <button class="btn" :disabled="fetching" @click="previewFetch">
              {{ fetching ? '拉取中…' : '拉取预览' }}
            </button>
            <button class="btn btn-primary" :disabled="fetching" @click="commitFetch">
              拉取并导入
            </button>
            <span class="text-xs text-muted">建议先预览：地址或格式不对时能看到对方返回的原文</span>
          </div>
        </template>

        <div v-if="importMode === 'paste'" class="flex items-center gap-2">
          <button class="btn" :disabled="importing || !importText.trim()" @click="previewImport">
            预览解析
          </button>
          <button
            class="btn btn-primary"
            :disabled="importing || !importText.trim()"
            @click="commitImport"
          >
            直接导入
          </button>
          <span class="text-xs text-muted">建议先预览：识别失败的行会逐行列出</span>
        </div>

        <div v-if="importMode === 'url' && fetchPreview" class="rounded-lg border border-border bg-panel-2 p-3">
          <div class="mb-2 text-sm">
            从 <code class="mono text-xs">{{ fetchPreview.url }}</code> 识别到
            <strong>{{ fetchPreview.parsed }}</strong> 个代理
            <span v-if="fetchPreview.bytes" class="text-muted">（{{ fetchPreview.bytes }} 字节）</span>
            <span v-if="fetchPreview.duplicates" class="text-muted">
              （{{ fetchPreview.duplicates }} 个重复已合并）
            </span>
          </div>
          <div v-if="fetchPreview.sample?.length" class="mb-2 space-y-0.5">
            <div v-for="s in fetchPreview.sample" :key="s.key" class="mono text-[11px] text-muted">
              {{ s.key }}<span v-if="s.has_auth"> · 带认证</span>
            </div>
          </div>
          <div v-if="fetchPreview.errors?.length" class="mt-2">
            <div class="mb-1 text-xs font-medium text-danger">
              {{ fetchPreview.errors.length }} 行无法识别：
            </div>
            <div class="max-h-40 space-y-0.5 overflow-y-auto">
              <div
                v-for="e in fetchPreview.errors"
                :key="e.line_no"
                class="mono text-[11px] text-muted"
              >
                第 {{ e.line_no }} 行：{{ e.reason }} — {{ e.raw }}
              </div>
            </div>
          </div>
        </div>

        <div v-if="importMode === 'paste' && importPreview" class="rounded-lg border border-border bg-panel-2 p-3">
          <div class="mb-2 text-sm">
            识别到 <strong>{{ importPreview.parsed }}</strong> 个代理
            <span v-if="importPreview.duplicates" class="text-muted">
              （{{ importPreview.duplicates }} 个重复已合并）
            </span>
          </div>
          <div v-if="importPreview.sample?.length" class="mb-2 space-y-0.5">
            <div v-for="s in importPreview.sample" :key="s.key" class="mono text-[11px] text-muted">
              {{ s.key }}<span v-if="s.has_auth"> · 带认证</span>
            </div>
          </div>
          <div v-if="importPreview.errors?.length" class="mt-2">
            <div class="mb-1 text-xs font-medium text-danger">
              {{ importPreview.errors.length }} 行无法识别：
            </div>
            <div class="max-h-40 overflow-y-auto space-y-0.5">
              <div
                v-for="e in importPreview.errors"
                :key="e.line_no"
                class="mono text-[11px] text-muted"
              >
                第 {{ e.line_no }} 行：{{ e.reason }} — {{ e.raw }}
              </div>
            </div>
          </div>
        </div>
      </div>
    </NModal>

    <ConfirmDialog
      v-model:show="confirmState.show"
      :title="confirmState.title"
      :consequences="confirmState.consequences"
      :confirm-text="confirmState.confirmText"
      :danger="confirmState.danger"
      :busy="confirmBusy"
      @confirm="runConfirm"
    />
  </div>
</template>
