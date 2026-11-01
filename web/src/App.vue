<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { NConfigProvider, NMessageProvider, NDialogProvider, NNotificationProvider } from 'naive-ui'
import { useLiveStore } from '@/stores/live'
import { useTheme } from '@/theme'
import { useNaiveTheme } from '@/theme/naive'
import { api } from '@/api/client'
import { link } from '@/api/link'

const route = useRoute()
const router = useRouter()
const live = useLiveStore()
const { theme, density, accent, THEMES: themes, ACCENTS: accents } = useTheme()
const { theme: naiveTheme, themeOverrides } = useNaiveTheme()

const NAV = [
  // No hint field: it was declared, never rendered, and made the array look like it
  // carried tooltips that do not exist.
  { key: 'overview', label: '概览', to: '/' },
  { key: 'pool', label: '代理池', to: '/pool' },
  { key: 'hijack', label: '劫持', to: '/hijack' },
  { key: 'settings', label: '设置', to: '/settings' },
  { key: 'logs', label: '日志', to: '/logs' },
]

const activeKey = computed(() => (route.name as string) ?? 'overview')

// The login route renders without the shell. Checked from the route rather than
// from an auth store: a stale auth flag must never be able to show the sidebar
// around a login form.
const isPublic = computed(() => route.meta.public === true)

const driverState = computed(() => live.driver?.state ?? '')
// Wording matches the hijack page, which says 已加载 / 未加载.
//
// The sidebar used to say 劫持运行中 while the page said 状态 running, so the same fact
// had two vocabularies and neither matched the button that changes it.
const driverLabel = computed(() => {
  switch (driverState.value) {
    case 'running':
      return '劫持已加载'
    case 'error':
      return '劫持加载失败'
    case 'unsupported':
      return '劫持不支持'
    default:
      return '劫持未加载'
  }
})
const driverDot = computed(() => {
  switch (driverState.value) {
    case 'running':
      return 'bg-ok'
    case 'error':
      return 'bg-danger'
    case 'unsupported':
      return 'bg-muted'
    default:
      return 'bg-warn'
  }
})

// The driver's warnings are the only place a leftover Proxifier LSP shows up, and
// that warning is the entire remedy for someone whose network broke after trying an
// older build. It sits at the top of every page rather than inside the hijack page so
// it cannot be missed.
const globalWarnings = computed(() => live.driver?.warnings ?? [])

const themeOpen = ref(false)

function pickTheme(t: (typeof themes)[number]['value']) {
  theme.value = t
}

function pickAccent(a: string) {
  accent.value = a
}

const statusBar = computed(() => {
  const pool = live.overview?.pool
  if (!pool) return null
  const mode = pool.mode ?? ''
  const modeText =
    { fixed_first: '固定优先', dynamic_first: '动态优先', fixed_only: '仅固定', dynamic_only: '仅动态' }[
      mode as string
    ] ?? mode
  return { modeText, fresh: pool.fresh ?? 0, total: pool.entries?.length ?? 0 }
})

// The socket is a shell concern: the login page has nothing to subscribe to, and opening a
// connection before the operator has authenticated only produces a rejected handshake in the
// server's log.
onMounted(() => {
  // Not on the login page: the handshake would be refused (that route is guarded like every
  // other), and a rejected upgrade retrying in the background is noise in the server's log
  // for a page that has nothing to subscribe to.
  if (!isPublic.value) {
    link.connect()
    live.start()
  }
})
onUnmounted(() => live.stop())

// Navigating between the shell and the login page must start/stop the subscriptions, which
// mounting alone cannot observe.
watch(isPublic, (pub) => {
  if (pub) {
    live.stop()
    link.close()
  } else {
    link.connect()
    live.start()
  }
})

// The footer reflects the socket's own state rather than a timer: "connected" and
// "reconnecting" want different wording, and a stale-data warning that only fires on a clock
// cannot tell them apart.
const linkLabel = computed(() => {
  switch (live.linkState) {
    case 'open':
      return '实时连接正常'
    case 'connecting':
      return '正在连接…'
    case 'reconnecting':
      return '重连中…'
    default:
      return '连接已关闭'
  }
})
const linkDot = computed(() => {
  switch (live.linkState) {
    case 'open':
      return 'bg-ok'
    case 'connecting':
    case 'reconnecting':
      return 'bg-warn'
    default:
      return 'bg-danger'
  }
})

const logoutOpen = ref(false)
async function logout() {
  logoutOpen.value = false
  try {
    await api.logout()
  } finally {
    live.stop()
    router.replace({ name: 'login' })
  }
}
</script>

<template>
  <NConfigProvider :theme="naiveTheme" :theme-overrides="themeOverrides">
    <NMessageProvider>
      <NDialogProvider>
        <NNotificationProvider>
          <!-- The login page stands alone: no sidebar, no status bar, no polling. -->
          <router-view v-if="isPublic" />
          <div v-else class="flex h-screen overflow-hidden bg-bg">
            <!-- Sidebar -->
            <aside
              class="no-print flex w-[196px] shrink-0 flex-col border-r border-border bg-panel"
            >
              <div class="px-4 pb-3 pt-5">
                <div class="flex items-center gap-2">
                  <div
                    class="flex h-7 w-7 items-center justify-center rounded-lg text-xs font-bold"
                    :style="{ background: 'var(--primary)', color: 'var(--primary-fg)' }"
                  >
                    IP
                  </div>
                  <div>
                    <div class="text-sm font-semibold leading-tight text-text">IPProxy</div>
                    <div class="text-[11px] leading-tight text-muted">短效代理池网关</div>
                  </div>
                </div>
              </div>

              <nav class="flex flex-col gap-0.5 px-2">
                <button
                  v-for="n in NAV"
                  :key="n.key"
                  class="nav-item w-full text-left"
                  :class="{ active: activeKey === n.key }"
                  @click="router.push(n.to)"
                >
                  <span class="flex-1">{{ n.label }}</span>
                </button>
              </nav>

              <div class="flex-1" />

              <!-- Driver state, always visible: an operator needs to know whether
                   traffic is being redirected without opening a specific page. -->
              <button
                class="mx-2 mb-2 flex items-center gap-2 rounded-lg px-3 py-2 text-left text-xs text-muted hover:bg-panel-2"
                @click="router.push('/hijack')"
              >
                <span class="h-1.5 w-1.5 shrink-0 rounded-full" :class="driverDot" />
                <span class="truncate">{{ driverLabel }}</span>
              </button>
              <div v-if="statusBar" class="mx-2 mb-3 px-3 text-[11px] leading-relaxed text-muted">
                <div>{{ statusBar.modeText }}</div>
                <div>可用 {{ statusBar.fresh }} / {{ statusBar.total }}</div>
                <div class="mt-1 flex items-center gap-1.5">
                  <span class="h-1.5 w-1.5 shrink-0 rounded-full" :class="linkDot" />
                  <span class="truncate">{{ linkLabel }}</span>
                </div>
              </div>

              <div class="border-t border-border px-2 py-2">
                <button class="nav-item w-full text-left" @click="logoutOpen = !logoutOpen">
                  会话
                  <span class="ml-auto text-[11px] text-muted">退出</span>
                </button>
                <div v-if="logoutOpen" class="mt-1 rounded-lg border border-border bg-panel-2 p-2.5">
                  <p class="mb-2 text-[11px] leading-relaxed text-muted">
                    退出后需要重新输入面板密码。若怀疑会话已泄露，请到「设置」使用「退出所有会话」。
                  </p>
                  <button class="btn w-full justify-center text-xs" @click="logout">退出登录</button>
                </div>
              </div>

              <div class="border-t border-border px-2 py-2">
                <button class="nav-item w-full text-left" @click="themeOpen = !themeOpen">
                  外观
                  <span class="ml-auto text-[11px] text-muted">{{ density === 'compact' ? '紧凑' : '标准' }}</span>
                </button>
                <div v-if="themeOpen" class="mt-1 space-y-2 rounded-lg border border-border bg-panel-2 p-2.5">
                  <div>
                    <div class="mb-1 text-[11px] text-muted">主题</div>
                    <div class="grid grid-cols-2 gap-1">
                      <button
                        v-for="t in themes"
                        :key="t.value"
                        class="rounded border px-1.5 py-1 text-[11px]"
                        :class="
                          theme === t.value
                            ? 'border-primary bg-primary-soft text-primary'
                            : 'border-border text-muted hover:text-text'
                        "
                        @click="pickTheme(t.value)"
                      >
                        {{ t.label }}
                      </button>
                    </div>
                  </div>
                  <div>
                    <div class="mb-1 text-[11px] text-muted">主色</div>
                    <div class="flex flex-wrap gap-1">
                      <button
                        v-for="a in accents"
                        :key="a.value || 'default'"
                        class="h-5 w-5 rounded border border-border"
                        :style="a.value ? { background: a.value } : { background: 'var(--primary)' }"
                        :title="a.label"
                        @click="pickAccent(a.value)"
                      />
                      <input
                        type="color"
                        class="h-5 w-6 cursor-pointer rounded border border-border bg-transparent p-0"
                        :value="accent || '#2563eb'"
                        title="自定义主色"
                        @input="pickAccent(($event.target as HTMLInputElement).value)"
                      />
                    </div>
                  </div>
                  <div>
                    <div class="mb-1 text-[11px] text-muted">密度</div>
                    <div class="grid grid-cols-2 gap-1">
                      <button
                        v-for="d in ['comfortable', 'compact'] as const"
                        :key="d"
                        class="rounded border px-1.5 py-1 text-[11px]"
                        :class="
                          density === d
                            ? 'border-primary bg-primary-soft text-primary'
                            : 'border-border text-muted hover:text-text'
                        "
                        @click="density = d"
                      >
                        {{ d === 'compact' ? '紧凑' : '标准' }}
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </aside>

            <!-- Content -->
            <main class="flex-1 overflow-y-auto">
              <div
                v-if="live.stale && live.lastError"
                class="no-print border-b border-border bg-warn-soft px-6 py-2 text-xs text-warn"
              >
                无法连接后端：{{ live.lastError }}
              </div>
              <div
                v-for="(w, i) in globalWarnings"
                :key="i"
                class="no-print border-b border-border bg-danger-soft px-6 py-2 text-xs text-danger"
              >
                {{ w }}
              </div>
              <router-view />
            </main>
          </div>
        </NNotificationProvider>
      </NDialogProvider>
    </NMessageProvider>
  </NConfigProvider>
</template>
