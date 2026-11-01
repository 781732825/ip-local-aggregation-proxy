<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { NModal, NSpin, useMessage } from 'naive-ui'
import Metric from '@/components/Metric.vue'
import StatePill from '@/components/StatePill.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import { api, type ProcessInfo, type HijackRule, type PidRule, type DriverStatus } from '@/api/client'
import { link } from '@/api/link'

const message = useMessage()

const status = ref<DriverStatus | null>(null)
const rules = ref<HijackRule[]>([])
const pidRules = ref<PidRule[]>([])
const busy = ref(false)

async function loadStatus() {
  try {
    status.value = await api.driverStatus()
  } catch (e: any) {
    message.error(e?.message ?? '读取驱动状态失败')
  }
}

// The driver state is pushed, not polled.
//
// This page is where a stale reading costs the most: it is the only place that says whether
// traffic is being intercepted right now, and the process list behind it changes as programs
// start and exit. A snapshot from page load would describe the moment the operator clicked a
// link.
//
// It also removes an ordering hazard. Start/stop used to write both status and live.driver by
// hand; with a push doing it, there is one writer, so the two cannot disagree about whether
// the driver is running.
let offDriver: (() => void) | null = null

function watchDriver() {
  if (offDriver) return
  offDriver = link.subscribe('driver', (data: any) => {
    if (!data) return
    status.value = data as DriverStatus
    // Rules live beside the driver but change through this page's own mutations, which
    // reload them explicitly. Refreshing here too would discard an in-flight edit for a
    // change the operator did not make.
  })
}

async function loadRules() {
  try {
    const res = await api.rules()
    rules.value = res.rules ?? []
    pidRules.value = res.pid_rules ?? []
  } catch (e: any) {
    message.error(e?.message ?? '读取规则失败')
  }
}

const includeNames = computed(() => rules.value.filter((r) => r.action === 'include'))
const excludeNames = computed(() => rules.value.filter((r) => r.action === 'exclude'))

// ---- process picker ---- //
const pickerOpen = ref(false)
const procs = ref<ProcessInfo[]>([])
const procSearch = ref('')
const procLoading = ref(false)

const filteredProcs = computed(() => {
  const q = procSearch.value.trim().toLowerCase()
  if (!q) return procs.value.slice(0, 200)
  return procs.value
    .filter((p) => p.name.toLowerCase().includes(q) || String(p.pid).includes(q))
    .slice(0, 200)
})

async function openPicker() {
  pickerOpen.value = true
  procLoading.value = true
  try {
    const res = await api.processList()
    procs.value = res.processes ?? []
  } catch (e: any) {
    message.error(e?.message ?? '枚举进程失败')
  } finally {
    procLoading.value = false
  }
}

async function addByName(p: ProcessInfo) {
  await addRule('name', p.name, 'include')
  pickerOpen.value = false
}

async function addByPID(p: ProcessInfo) {
  await addPidRule(p.pid, 'include')
  pickerOpen.value = false
}

// driverRunning mirrors what the state pill shows, so messages can distinguish
// "saved" from "in effect". Editing rules with the driver stopped is legitimate; claiming
// the rule is already intercepting traffic is not.
const driverRunning = computed(() => status.value?.state === 'running')

// driverLabel answers the question the page exists to answer, in words.
//
// It used to be a Metric labelled 驱动 whose value was the driver's internal name
// (netfilter) with a second line reading 状态 running. Neither word means anything to
// someone who wants to know whether their traffic is being intercepted.
const driverLabel = computed(() => {
  switch (status.value?.state) {
    case 'running':
      return '已加载'
    case 'error':
      return '加载失败'
    case 'unsupported':
      return '不支持'
    default:
      return '未加载'
  }
})

const driverTone = computed<'ok' | 'danger' | 'default'>(() => {
  switch (status.value?.state) {
    case 'running':
      return 'ok'
    case 'error':
    case 'unsupported':
      return 'danger'
    default:
      return 'default'
  }
})

// ---- rule CRUD ---- //
async function addRule(kind: string, pattern: string, action: string) {
  busy.value = true
  try {
    await api.addRule({ kind, pattern, action })
    // "已生效" only when a driver is actually running. With the driver stopped the rule
    // is persisted and reported as 200, because editing rules while stopped is a normal
    // thing to do -- but nothing is being intercepted yet, and claiming otherwise makes
    // the next "why is my traffic not going through the proxy" question unanswerable.
    message.success(driverRunning.value ? '规则已添加并生效' : '规则已保存；驱动未启动，启动后生效')
    await loadRules()
  } catch (e: any) {
    message.error(e?.message ?? '添加失败')
  } finally {
    busy.value = false
  }
}

async function addPidRule(pid: number, action: string) {
  busy.value = true
  try {
    const res = await api.addPidRule(pid, action)
    message.success(
      driverRunning.value
        ? res.note || 'PID 规则已生效'
        : 'PID 规则已记录；驱动未启动，启动后生效',
    )
    await loadRules()
  } catch (e: any) {
    message.error(e?.message ?? '添加失败')
  } finally {
    busy.value = false
  }
}

const manualName = ref('')
const manualAction = ref<'include' | 'exclude'>('include')
const manualPid = ref('')
const manualPidAction = ref<'include' | 'exclude'>('include')

async function submitManualName() {
  const v = manualName.value.trim()
  if (!v) return
  await addRule('name', v, manualAction.value)
  manualName.value = ''
}

async function submitManualPid() {
  const n = Number(manualPid.value.trim())
  if (!Number.isInteger(n) || n <= 0) {
    message.warning('PID 必须是正整数')
    return
  }
  await addPidRule(n, manualPidAction.value)
  manualPid.value = ''
}

// ---- confirmations for state changes ---- //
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
  confirmText: '',
  danger: false,
  run: async () => {},
})
const confirmBusy = ref(false)

function ask(o: {
  title: string
  consequences: string[]
  confirmText: string
  danger?: boolean
  run: () => Promise<void>
}) {
  confirmState.value = { danger: false, ...o, show: true }
}

async function runConfirm() {
  confirmBusy.value = true
  try {
    await confirmState.value.run()
    confirmState.value.show = false
  } catch (e: any) {
    message.error(e?.message ?? '操作失败')
  } finally {
    confirmBusy.value = false
  }
}

function startDriver() {
  ask({
    title: '启动透明劫持',
    consequences: [
      '开始按下面的规则重定向进程连接。',
      '被劫持的程序，其全部外网连接都会走代理，包括它的更新检查和后台同步。',
      '同时被劫持和排除的进程以排除为准。',
    ],
    confirmText: '启动',
    run: async () => {
      // None of these three lines write a status any more.
      //
      // The reply still carries one, and it is applied below so the button state flips
      // immediately -- but live.driver is left to the push, which is the single writer.
      // Assigning it here as well is how the sidebar and this page ended up able to
      // disagree: two writers, no ordering.
      const res = await api.driverStart()
      if (res.status) status.value = res.status
      message.success('劫持已启动')
    },
  })
}

function stopDriver() {
  ask({
    title: '停止透明劫持',
    consequences: [
      '停止后所有进程恢复直连；HTTP / SOCKS5 入口不受影响。',
      '已建立的连接会被中断。',
    ],
    confirmText: '停止',
    run: async () => {
      const res = await api.driverStop()
      if (res.status) status.value = res.status
      message.success('劫持已停止')
    },
  })
}

function deleteRule(r: HijackRule) {
  ask({
    title: '删除这条规则',
    consequences: [`删除后「${r.pattern}」将不再被${r.action === 'include' ? '劫持' : '排除'}。`],
    confirmText: '删除',
    danger: true,
    run: async () => {
      await api.deleteRule(r.id)
      message.success('已删除')
      await loadRules()
    },
  })
}

function deletePidRule(p: PidRule) {
  ask({
    title: '删除这条临时规则',
    consequences: [`PID ${p.pid} 的临时规则会被移除（它本来也会在重启后消失）。`],
    confirmText: '删除',
    danger: true,
    run: async () => {
      await api.deletePidRule(p.pid)
      message.success('已删除')
      await loadRules()
    },
  })
}

const hijackedProcs = computed(() => status.value?.processes ?? [])

onMounted(async () => {
  // Subscribe before the first read, so a state change that lands during the initial
  // round trip is not lost.
  watchDriver()
  await Promise.all([loadStatus(), loadRules()])
})

onUnmounted(() => {
  offDriver?.()
  offDriver = null
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1 class="page-title">透明劫持</h1>
        <p class="page-sub">
          勾选的程序无需任何代理设置，它的外网连接会自动经过代理池。其他程序完全不受影响。
        </p>
      </div>
    </div>

    <!-- Leftover-LSP warning. We deliberately do not delete files under %SystemRoot%
         on our own; the warning is the remedy. -->
    <div v-if="status?.warnings?.length" class="notice danger mb-3">
      <div v-for="(w, i) in status.warnings" :key="i">{{ w }}</div>
    </div>

    <div class="grid grid-cols-2 gap-3 md:grid-cols-4">
      <Metric
        label="劫持状态"
        :value="driverLabel"
        :sub="status?.reason || ''"
        :tone="driverTone"
      />
      <Metric
        label="连接数"
        :value="hijackedProcs.reduce((a, p) => a + p.conns, 0)"
        sub="本次运行累计"
      />
      <Metric
        label="劫持规则"
        :value="includeNames.length"
        :sub="`排除规则 ${excludeNames.length} 条`"
      />
      <Metric
        label="临时 PID 规则"
        :value="pidRules.length"
        sub="重启后失效"
        :tone="pidRules.length > 0 ? 'warn' : 'default'"
      />
    </div>

    <div class="card mt-3">
      <div class="flex flex-wrap items-center gap-2">
        <button
          class="btn btn-primary"
          :disabled="status?.state === 'running'"
          @click="startDriver"
        >
          启动劫持
        </button>
        <button class="btn" :disabled="status?.state !== 'running'" @click="stopDriver">
          停止
        </button>
        <span v-if="status && !status.is_admin" class="ml-auto text-xs text-warn">
          非管理员权限，无法加载
        </span>
      </div>
      <p v-if="status?.hint" class="mt-2 text-xs leading-relaxed text-muted">{{ status.hint }}</p>
    </div>

    <div class="mt-3 grid gap-3 xl:grid-cols-2">
      <!-- Rules -->
      <div class="card">
        <div class="mb-2 flex items-baseline justify-between">
          <h2 class="text-sm font-semibold text-text">进程规则</h2>
          <button class="btn text-xs" @click="openPicker">从运行中的进程选择</button>
        </div>

        <div class="mb-3 flex flex-wrap gap-1.5">
          <input
            v-model="manualName"
            class="input w-40 py-1 text-xs"
            placeholder="进程名，例如 chrome.exe"
            @keydown.enter="submitManualName"
          />
          <select v-model="manualAction" class="input w-auto py-1 text-xs">
            <option value="include">劫持</option>
            <option value="exclude">排除</option>
          </select>
          <button class="btn text-xs" :disabled="busy || !manualName.trim()" @click="submitManualName">
            添加
          </button>
        </div>

        <div v-if="rules.length === 0" class="py-6 text-center text-xs text-muted">
          还没有规则。加一条「劫持」规则后，那个程序的连接才会走代理。
        </div>

        <table v-else class="table">
          <thead>
            <tr>
              <th>进程</th>
              <th>动作</th>
              <th class="w-16"></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in rules" :key="r.id">
              <td class="mono text-xs">{{ r.pattern }}</td>
              <td><StatePill :state="r.action" /></td>
              <td class="text-right">
                <button class="text-xs text-danger hover:underline" @click="deleteRule(r)">
                  删除
                </button>
              </td>
            </tr>
          </tbody>
        </table>

        <div v-if="rules.length > 0" class="mt-2 text-[11px] leading-relaxed text-muted">
          同时出现在两边的进程不会被劫持：排除优先。
        </div>
      </div>

      <!-- Transient PID rules -->
      <div class="card">
        <h2 class="mb-2 text-sm font-semibold text-text">临时 PID 规则</h2>

        <div class="mb-3 flex flex-wrap gap-1.5">
          <input
            v-model="manualPid"
            class="input w-32 py-1 text-xs"
            placeholder="PID"
            @keydown.enter="submitManualPid"
          />
          <select v-model="manualPidAction" class="input w-auto py-1 text-xs">
            <option value="include">劫持</option>
            <option value="exclude">排除</option>
          </select>
          <button class="btn text-xs" :disabled="busy || !manualPid.trim()" @click="submitManualPid">
            添加
          </button>
        </div>

        <p class="mb-2 text-[11px] leading-relaxed text-muted">
          只存在内存里，重启后失效。要长期生效请用上面的进程名规则。
        </p>

        <div v-if="pidRules.length === 0" class="py-4 text-center text-xs text-muted">
          没有临时 PID 规则
        </div>

        <table v-else class="table">
          <thead>
            <tr>
              <th>PID</th>
              <th>动作</th>
              <th class="w-16"></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="p in pidRules" :key="p.pid">
              <td class="mono text-xs">{{ p.pid }}</td>
              <td>
                <span class="flex items-center gap-1.5">
                  <StatePill :state="p.action" />
                  <span class="tag bg-warn-soft text-warn">临时</span>
                </span>
              </td>
              <td class="text-right">
                <button class="text-xs text-danger hover:underline" @click="deletePidRule(p)">
                  删除
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Protected processes: the reason a rule can be refused. -->
    <div class="card mt-3">
      <div class="mb-1 flex items-baseline justify-between">
        <h2 class="text-sm font-semibold text-text">始终不劫持的进程</h2>
        <span class="text-xs text-muted">本程序及其上级进程</span>
      </div>
      <p class="mb-2 text-[11px] leading-relaxed text-muted">
        硬性排除，任何规则都无法覆盖。按名字匹配不区分身份，而启动本程序的终端往往和你
        要劫持的目标同名（例如都是 node.exe）；一旦连带劫持了它，代理不可用时你会同时
        失去本程序的输出和面板。
      </p>
      <table v-if="status?.protected?.length" class="table">
        <thead>
          <tr>
            <th>进程</th>
            <th>PID</th>
            <th>原因</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in status.protected" :key="p.pid">
            <td class="mono text-xs">{{ p.name }}</td>
            <td class="mono text-xs">{{ p.pid }}</td>
            <td class="text-xs text-muted">{{ p.reason }}</td>
          </tr>
        </tbody>
      </table>
      <div v-else class="text-xs text-muted">无法读取进程关系（非 Windows 或权限不足）。</div>

      <div class="notice info mt-3 text-xs">
        <strong>要测试劫持？</strong>
        别拿正在用的终端当目标。给 <code class="mono">hijacktest.exe</code> 加一条劫持规则再运行它，
        只有它自己的连接会走代理，它还会打印实际用到的证书，能直接看出流量是否真的经过代理。
      </div>
    </div>

    <!-- Hijacked connections -->
    <div class="card mt-3">
      <h2 class="mb-2 text-sm font-semibold text-text">被劫持的进程</h2>
      <div v-if="hijackedProcs.length === 0" class="py-6 text-center text-xs text-muted">
        {{ status?.state === 'running' ? '暂无进程发起连接' : '劫持未运行' }}
      </div>
      <table v-else class="table">
        <thead>
          <tr>
            <th>进程</th>
            <th>PID</th>
            <th>连接</th>
            <th>活跃</th>
            <th>最近目标</th>
            <th>最近时间</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in hijackedProcs" :key="p.pid">
            <td class="mono text-xs">{{ p.name }}</td>
            <td class="mono text-xs">{{ p.pid }}</td>
            <td class="mono text-xs">{{ p.conns }}</td>
            <td class="mono text-xs">{{ p.active }}</td>
            <td class="mono text-xs text-muted">{{ p.last_dst || '—' }}</td>
            <td class="mono text-xs text-muted">{{ p.last_at || '—' }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Process picker -->
    <NModal v-model:show="pickerOpen" preset="card" title="选择进程" style="max-width: 640px">
      <input v-model="procSearch" class="input mb-2 text-sm" placeholder="按进程名或 PID 搜索" />
      <div v-if="procLoading" class="py-8"><NSpin size="small" /></div>
      <div v-else class="max-h-[440px] overflow-y-auto">
        <div v-if="filteredProcs.length === 0" class="py-6 text-center text-xs text-muted">
          没有匹配的进程
        </div>
        <table v-else class="table">
          <thead>
            <tr>
              <th>进程</th>
              <th>PID</th>
              <th>路径</th>
              <th class="w-28"></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="p in filteredProcs" :key="p.pid">
              <td class="mono text-xs">
                {{ p.name }}
                <span v-if="p.has_rule" class="tag ml-1 bg-primary-soft text-primary">已有规则</span>
              </td>
              <td class="mono text-xs">{{ p.pid }}</td>
              <td class="max-w-[220px] truncate text-[11px] text-muted" :title="p.path">
                {{ p.path || '（无权限读取）' }}
              </td>
              <td class="text-right">
                <button class="btn px-1.5 py-0.5 text-xs" @click="addByName(p)">按名</button>
                <button class="ml-1 btn px-1.5 py-0.5 text-xs" @click="addByPID(p)">按 PID</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <template #footer>
        <div class="text-[11px] leading-relaxed text-muted">
          「按名」重启后仍然有效，适合 chrome.exe 这类长期存在的程序；
          「按 PID」只在本次运行有效，适合一次性测试。
        </div>
      </template>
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
