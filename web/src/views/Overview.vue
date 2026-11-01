<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { NProgress } from 'naive-ui'
import EChart from '@/components/EChart.vue'
import Metric from '@/components/Metric.vue'
import { useLiveStore } from '@/stores/live'
import { api, type FixedRow, type CheckProgress } from '@/api/client'
import { link } from '@/api/link'

const live = useLiveStore()
const router = useRouter()

const fixedRows = ref<FixedRow[]>([])
const fixedLoaded = ref(false)
const progress = ref<CheckProgress | null>(null)

const pool = computed(() => live.overview?.pool)
const counters = computed(() => pool.value?.counters ?? {})
const gen = computed(() => live.overview?.generation)
const contention = computed(() => live.overview?.contention)

// The dynamic and fixed halves are counted separately: a single "usable" number
// hides the case that matters most -- the fixed pool being empty is why every
// request is being billed.
const dynamicEntries = computed(() =>
  (pool.value?.entries ?? []).filter((e: any) => e.kind !== 'fixed'),
)
const freshDynamic = computed(() => dynamicEntries.value.filter((e: any) => e.state !== 'bad').length)

const fixedOK = computed(() => fixedRows.value.filter((r) => r.state === 'ok').length)
const fixedDisabled = computed(() => fixedRows.value.filter((r) => r.state === 'disabled').length)
const fixedRemoved = computed(() => fixedRows.value.filter((r) => r.state === 'removed').length)

const successRate = computed(() => {
  const c = counters.value
  const total = (c.success ?? 0) + (c.fail ?? 0)
  if (!total) return '—'
  return `${Math.round(((c.success ?? 0) / total) * 100)}%`
})

const MODE_LABEL: Record<string, string> = {
  fixed_first: '固定优先',
  dynamic_first: '动态优先',
  fixed_only: '仅固定',
  dynamic_only: '仅动态',
}
const modeText = computed(() => {
  const m: string = pool.value?.mode ?? ''
  return MODE_LABEL[m] ?? m
})

function labels(series: Array<{ ts: number }>) {
  return series.map((b) => {
    const d = new Date(b.ts * 1000)
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
  })
}

const throughputOption = computed(() => {
  const series = live.overview?.series ?? []
  return {
    grid: { left: 46, right: 46, top: 30, bottom: 26 },
    tooltip: { trigger: 'axis' },
    legend: { data: ['成功', '失败', '租约', '流量 (KB/s)'], top: 0 },
    xAxis: { type: 'category', data: labels(series) },
    yAxis: [
      { type: 'value', name: '请求' },
      { type: 'value', name: '租约', splitLine: { show: false } },
    ],
    series: [
      {
        name: '成功',
        type: 'line',
        smooth: true,
        showSymbol: false,
        areaStyle: { opacity: 0.15 },
        data: series.map((b) => b.success),
      },
      {
        name: '失败',
        type: 'line',
        smooth: true,
        showSymbol: false,
        areaStyle: { opacity: 0.15 },
        data: series.map((b) => b.fail),
      },
      {
        name: '租约',
        type: 'bar',
        yAxisIndex: 1,
        data: series.map((b) => b.leases),
        barMaxWidth: 10,
        opacity: 0.55,
      },
      {
        // Bytes flowing through the gateway, as a rate.
        //
        // A bucket is one minute, so its byte counts are a per-minute total; dividing by
        // 60 gives a KB/s figure that is comparable between buckets regardless of how
        // full the last one is. Shown as a line on the request axis because the shape
        // (did traffic spike?) matters more than the absolute number, which is why it is
        // not given its own second axis.
        name: '流量 (KB/s)',
        type: 'line',
        smooth: true,
        showSymbol: false,
        lineStyle: { type: 'dashed' },
        data: series.map((b) => ((b.bytes_up + b.bytes_down) / 1024 / 60).toFixed(1)),
      },
    ],
  }
})

const genPercent = computed(() => {
  const g = gen.value
  if (!g || !g.ttl_secs) return 0
  return Math.max(0, Math.min(100, Math.round((g.expires_in_secs / g.ttl_secs) * 100)))
})

async function loadFixed() {
  try {
    const res = await api.fixedProxies()
    fixedRows.value = res.proxies ?? []
    fixedLoaded.value = true
  } catch {
    // The overview still renders without the fixed pool; a failure here must not
    // blank the whole page.
    fixedLoaded.value = true
  }
}

async function loadProgress() {
  try {
    const res = await api.checkProgress()
    progress.value = res.progress
  } catch {
    progress.value = null
  }
}

// The fixed-pool half of this page is pushed on the same topic the pool page uses.
//
// The dynamic half already arrives through the live store's pool subscription; without this
// the card would compare a live number against a fixed-pool count frozen at page load, and the
// two halves of one sentence would describe different moments.
let offFixed: (() => void) | null = null

function watchFixed() {
  if (offFixed) return
  offFixed = link.subscribe('fixed', (data: any) => {
    if (!data) return
    if (data.proxies) {
      fixedRows.value = data.proxies as FixedRow[]
      fixedLoaded.value = true
    }
    if (data.progress) progress.value = data.progress as CheckProgress
  })
}

onMounted(() => {
  // Subscribe first: the one-shot reads below are the initial value, not the source of
  // truth, and a push that lands between them must win.
  watchFixed()
  void loadFixed()
  void loadProgress()
})

onUnmounted(() => {
  offFixed?.()
  offFixed = null
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1 class="page-title">概览</h1>
        <p class="page-sub">
          动态池按次计费、固定在 1 分钟左右失效；固定池是你自己的长期代理。两种池各自统计，
          当前模式决定谁先用。
        </p>
      </div>
      <button class="btn" @click="router.push('/settings')">调整设置</button>
    </div>

    <div class="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
      <Metric
        label="动态池可用"
        :value="`${freshDynamic} / ${dynamicEntries.length}`"
        :sub="`共 ${dynamicEntries.length} 个短效 IP`"
        :tone="freshDynamic > 0 ? 'ok' : 'warn'"
      />
      <Metric
        label="固定池正常"
        :value="fixedLoaded ? `${fixedOK} / ${fixedRows.length}` : '…'"
        :sub="`禁用 ${fixedDisabled} · 回收站 ${fixedRemoved}`"
        :tone="fixedOK > 0 ? 'ok' : 'default'"
      />
      <Metric label="当前模式" :value="modeText || '—'" sub="四种模式可在代理池页切换" />
      <Metric label="成功率" :value="successRate" sub="本次运行累计" />
      <Metric
        label="P50 拨号"
        :value="`${counters.p50_dial_ms ?? 0} ms`"
        sub="真实拨号到上游的耗时"
      />
      <Metric
        label="运行时长"
        :value="`${Math.floor((live.overview?.uptime_secs ?? 0) / 60)} 分`"
        :sub="gen ? `代次 #${gen.gen}` : ''"
      />
    </div>

    <!--
      Queue depth. Nothing throttles on these numbers -- they exist so a saturated pool
      looks different from a slow one. Without this, "40 clients waiting behind 3 entries"
      was indistinguishable from "the upstreams are slow", and both rendered as idle cards.
    -->
    <div
      v-if="contention && contention.waiting > 0"
      class="notice info mb-4"
      :class="contention.waiting > contention.selectable ? 'warn' : 'info'"
    >
      <span class="mono text-xs">
        {{ contention.waiting }} 个请求正在等待上游
      </span>
      <span class="ml-2 text-xs">
        （可租用 {{ contention.selectable }} 个，已租出 {{ contention.leases_in_use }} 个）
        <template v-if="contention.waiting > contention.selectable">
          排队数超过可用数：可提高 low_watermark、加固定代理，或降低并发。
        </template>
      </span>
    </div>

    <div v-if="progress?.running" class="notice info mb-4">
      正在检测固定池：{{ progress.done }} / {{ progress.total }}
      <NProgress
        class="mt-1.5"
        type="line"
        :percentage="progress.total ? Math.round((progress.done / progress.total) * 100) : 0"
        :height="6"
        :show-indicator="false"
      />
    </div>

    <div class="grid gap-3 xl:grid-cols-[1.6fr_1fr]">
      <div class="card">
        <div class="mb-2 flex items-baseline justify-between">
          <h2 class="text-sm font-semibold text-text">吞吐</h2>
          <span class="text-xs text-muted">最近 60 分钟</span>
        </div>
        <EChart :option="throughputOption" height="240px" />
      </div>

      <div class="card">
        <h2 class="mb-3 text-sm font-semibold text-text">动态池代次</h2>
        <template v-if="gen">
          <div class="mb-1 flex items-baseline justify-between text-xs">
            <span class="text-muted">第 {{ gen.gen }} 代</span>
            <span class="mono text-text">剩余 {{ gen.expires_in_secs }}s</span>
          </div>
          <NProgress
            type="line"
            :percentage="genPercent"
            :height="8"
            :show-indicator="false"
            :status="genPercent < 20 ? 'warning' : 'default'"
          />
          <div class="mt-3 space-y-1 text-xs text-muted">
            <div>模式：{{ gen.mode }}</div>
            <div>等待新批次的请求：{{ gen.waiting }}</div>
            <div>预取中：{{ gen.prefetching ? '是' : '否' }}</div>
          </div>
          <p class="mt-3 text-xs leading-relaxed text-muted">
            短效 IP 约一分钟失效，"一代"就是一批 IP 的生命周期。剩余时间见底时，
            严格模式会挂起请求等下一批，预取模式提前换。
          </p>
        </template>
        <div v-else class="py-6 text-center text-xs text-muted">
          当前模式不使用动态池
        </div>
      </div>
    </div>

    <!-- Fixed pool attention list: the actionable rows, not the whole table. -->
    <div v-if="fixedRows.length > 0" class="card mt-3">
      <div class="mb-2 flex items-baseline justify-between">
        <h2 class="text-sm font-semibold text-text">固定池需要注意</h2>
        <button class="btn" @click="router.push('/pool')">查看全部</button>
      </div>
      <div v-if="fixedDisabled + fixedRemoved === 0" class="text-xs text-muted">
        没有失效或被禁用的固定代理。
      </div>
      <table v-else class="table">
        <thead>
          <tr>
            <th>代理</th>
            <th>状态</th>
            <th>连续失败</th>
            <th>最近错误</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="r in fixedRows.filter((r) => r.state !== 'ok').slice(0, 8)"
            :key="r.key"
          >
            <td class="mono text-xs">{{ r.key }}</td>
            <td>
              <span
                class="tag"
                :class="r.state === 'removed' ? 'bg-panel-2 text-muted' : 'bg-warn-soft text-warn'"
              >
                {{ r.state === 'removed' ? '回收站' : '已禁用' }}
              </span>
            </td>
            <td class="mono text-xs">{{ r.fails_consecutive }}</td>
            <td class="max-w-[320px] truncate text-xs text-muted" :title="r.last_error">
              {{ r.last_error || '—' }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
