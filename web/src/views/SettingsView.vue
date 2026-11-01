<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { NSpin, useMessage } from 'naive-ui'
import { api, type SettingsView } from '@/api/client'
import { useLiveStore } from '@/stores/live'
import { link } from '@/api/link'
import SourcesEditor from '@/components/SourcesEditor.vue'

const message = useMessage()
const live = useLiveStore()

const loading = ref(true)
const saving = ref(false)
const needRestart = ref<string[]>([])
const expanded = reactive<Record<string, boolean>>({
  listen: true,
  pool: true,
  dial: false,
  tunnel: false,
  refresh: false,
  stats: false,
  hijack: false,
  sources: false,
  auth: true,
  proxyAuth: false,
  fixed: false,
  check: false,
  logging: false,
  backup: false,
})

// The form mirrors the JSON the API accepts. It is a separate shape from the server's
// full settings view because this page only owns a subset -- sending the whole object
// back would let a stale tab overwrite fields it never rendered.
// Every value below is a placeholder that only exists because `reactive` needs an
// initial shape. Nothing here is a default in the sense of "what the server will use":
// fill() overwrites all of it from GET /api/settings before the form is shown.
//
// The distinction is load-bearing and has already cost a bug. hedge_delay_ms used to be
// hardcoded to 400 here while the server's default was 800; the page looked right
// because fill() replaced it, but any future field that missed a fill() line would
// render this number and write it over the stored value on the next save. Duplicating
// server defaults in the client is the mechanism by which that class of bug happens, so
// the numbers here are only "something of the right type".
//
// The one exception is the comment on 0 for the lease caps: that 0 is a real default and
// is documented as such below.
const form = reactive({
  http_enabled: true,
  http_listen: '',
  http_max_conns: 512,
  pool_max_entries: 2000,
  socks5_enabled: true,
  socks5_listen: '',
  socks5_max_conns: 512,
  metrics_enabled: false,
  metrics_token: '',
  admin_listen: '',
  // The PANEL login password. Separate from proxy_auth_* below: one decides who can
  // open the console, the other decides which clients may use the proxy listeners.
  // They were previously the same field, which meant "change the panel password"
  // actually turned on proxy authentication and left the panel password unchanged.
  panel_password: '',
  panel_password2: '',
  // Proxy entry credentials (server.auth.*), the HTTP/SOCKS5 side.
  proxy_auth_enabled: false,
  proxy_auth_username: 'u',
  proxy_auth_password: '',

  rotation: 'sticky',
  pool_mode: 'fixed_first',
  // Tunnel watchdogs and the HTTPS routing preference. See client.ts: these were live
  // settings with no control anywhere.
  tunnel_idle_secs: 90,
  tunnel_first_byte_secs: 10,
  tunnel_stall_secs: 8,
  prefer_socks5_for_https: true,
  // 0 = off. Both are documented with a :min="0" control, which is why they are plain
  // numbers here rather than a sentinel: 0 is a legitimate value for each.
  rotate_before_expiry_ms: 0,
  max_connection_lifetime_secs: 0,

  // Batch refresh policy.
  refresh_mode: 'prefetch',
  generation_ttl_secs: 60,
  prefetch_lead_secs: 10,
  strict_wait_secs: 15,

  // Statistics retention.
  stats_persist: true,
  stats_retain_minutes: 180,

  // Hijack driver. The rule lists are edited on the hijack page; these three are about
  // the listener and the filter, which is what this page owns.
  transparent_enabled: false,
  transparent_listen: '',
  transparent_driver: 'auto',
  transparent_sni_sniff: true,
  transparent_max_connections: 256,

  // fail | direct. "direct" leaks the real IP when the pool is empty, so it is spelled
  // out here rather than left to the database.
  dial_fallback: 'fail',
  dial_strategy: 'hedge',

  // Destination filters for the transparent entry. Kept as comma-separated text: the wire
  // format is a list, and a per-item editor for two short lists is more UI than value.
  // 0 in the list would be meaningless, so no numeric coercion here.
  exclude_targets_text: '',
  exclude_ports_text: '',

  // Upstream retirement thresholds. The two kinds of proxy need different values:
  // a short-lived IP that fails once is dead, while the operator's own server
  // failing once is usually the target refusing the connection.
  max_fails: 1,
  fail_cooldown_secs: 60,
  fixed_max_fails: 3,
  fixed_fail_cooldown_secs: 30,

  // Spend ceilings. 0 means unlimited, which is the shipping default -- the only
  // numeric field on this page where 0 is legal.
  max_leases_per_hour: 0,
  max_leases_per_day: 0,

  // Manual probe depth. "none" returns OK for everything without testing, so the
  // panel labels it instead of showing green.
  probe_mode: 'tcp',

  total_timeout_ms: 8000,
  tcp_timeout_ms: 3000,
  attempt_timeout_ms: 7000,
  hedge_delay_ms: 800,
  max_attempts: 4,

  removal_mode: 'recycle',
  // Recycle-bin retention in HOURS on screen, seconds on the wire: the setting's unit is
  // hours, and a seconds field would be unusable for "7 days". The conversion lives in
  // fill() and buildPatch() so there is exactly one place it can be wrong.
  recycle_retention_hours: 168,
  // Empty means the pool page hides its 重新拉取 button.
  fetch_url: '',

  check_enabled: true,
  check_depth: 'protocol',
  check_interval_secs: 600,
  check_concurrency: 16,
  check_timeout_ms: 8000,
  check_fail_threshold: 3,
  check_canary: 'www.gstatic.com:443',
  check_retest_valid: false,
  check_canary_probe: true,
  check_cooldown_secs: 1800,
  check_min_interval_secs: 60,
  admin_max_ws_conns: 32,

  log_level: 'info',
})


const hasPassword = ref(false)
const hasProxyAuth = ref(false)
const savingPanelPassword = ref(false)

// splitList turns a comma-separated field into the array the API expects.
//
// Commas only: CIDRs and ports never contain one, while spaces do appear in some IPv6
// spellings, so splitting on whitespace would corrupt a prefix.
function splitList(text: string): string[] {
  return text
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
}

function fill(s: SettingsView) {
  form.http_enabled = s.server.http.enabled
  form.http_listen = s.server.http.listen
  form.http_max_conns = s.server.http.max_conns
  form.socks5_max_conns = s.server.socks5.max_conns
  form.metrics_enabled = s.server.admin.metrics_enabled
  form.metrics_token = s.server.admin.metrics_token
  form.socks5_enabled = s.server.socks5.enabled
  form.socks5_listen = s.server.socks5.listen
  form.admin_listen = s.server.admin.listen
  hasProxyAuth.value = s.server.auth.has_password
  form.proxy_auth_enabled = s.server.auth.enabled
  form.proxy_auth_username = s.server.auth.username

  form.rotation = s.pool.rotation
  form.pool_mode = s.pool_mode
  // These four were declared and sent on save but never loaded, so the page rendered
  // the hardcoded defaults and the first save wrote them over the real values. Silent
  // data loss on an untouched field.
  form.max_fails = s.pool.max_fails
  form.fail_cooldown_secs = s.pool.fail_cooldown_secs
  form.fixed_max_fails = s.pool.fixed_max_fails
  form.fixed_fail_cooldown_secs = s.pool.fixed_fail_cooldown_secs
  form.max_leases_per_hour = s.pool.max_leases_per_hour
  form.max_leases_per_day = s.pool.max_leases_per_day
  form.probe_mode = s.probe?.mode ?? 'tcp'
  form.tunnel_idle_secs = s.pool.tunnel_idle_secs
  form.tunnel_first_byte_secs = s.pool.tunnel_first_byte_secs
  form.tunnel_stall_secs = s.pool.tunnel_stall_secs
  form.prefer_socks5_for_https = s.pool.prefer_socks5_for_https
  form.rotate_before_expiry_ms = s.pool.rotate_before_expiry_ms
  form.max_connection_lifetime_secs = s.pool.max_connection_lifetime_secs
  form.refresh_mode = s.refresh.mode
  form.generation_ttl_secs = s.refresh.generation_ttl_secs
  form.prefetch_lead_secs = s.refresh.prefetch_lead_secs
  form.strict_wait_secs = s.refresh.strict_wait_secs
  form.stats_persist = s.stats.persist
  form.stats_retain_minutes = s.stats.retain_minutes
  form.transparent_enabled = s.transparent.enabled
  form.transparent_listen = s.transparent.listen
  form.transparent_driver = s.transparent.driver
  form.transparent_sni_sniff = s.transparent.sni_sniff
  form.transparent_max_connections = s.transparent.max_connections
  form.dial_fallback = s.dial.fallback
  form.dial_strategy = s.dial.strategy || 'hedge'
  form.recycle_retention_hours = Math.round(s.fixed.recycle_retention_secs / 3600)
  form.exclude_targets_text = (s.transparent.exclude_targets ?? []).join(', ')
  form.exclude_ports_text = (s.transparent.exclude_ports ?? []).join(', ')
  form.total_timeout_ms = s.dial.total_timeout_ms
  form.tcp_timeout_ms = s.dial.tcp_timeout_ms
  form.attempt_timeout_ms = s.dial.attempt_timeout_ms
  form.hedge_delay_ms = s.dial.hedge_delay_ms
  form.max_attempts = s.dial.max_attempts

  form.removal_mode = s.fixed.removal_mode
  form.recycle_retention_hours = Math.round(s.fixed.recycle_retention_secs / 3600)
  form.fetch_url = s.fixed.fetch_url ?? ''

  form.check_enabled = s.check.enabled
  form.check_depth = s.check.depth
  form.check_interval_secs = s.check.interval_secs
  form.check_concurrency = s.check.concurrency
  form.check_timeout_ms = s.check.timeout_ms
  form.check_fail_threshold = s.check.fail_threshold
  form.check_canary = s.check.canary
  form.check_retest_valid = s.check.retest_valid
  form.check_canary_probe = s.check.canary_probe
  form.check_cooldown_secs = s.check.cooldown_secs
  form.check_min_interval_secs = s.check.min_interval_secs
  form.admin_max_ws_conns = s.server.admin.max_ws_conns
  form.pool_max_entries = s.pool.max_entries

  form.log_level = s.logging?.level ?? 'info'
}

async function load() {
  loading.value = true
  try {
    // Two sources, both required: settings carries the proxy-entry credentials, auth
    // state carries whether the PANEL password exists. Conflating them is what made the
    // page claim "未设置密码" on loopback while a password really was set -- the settings
    // view has no field for the panel password at all.
    const [s, st] = await Promise.all([api.settings(), api.authState()])
    fill(s)
    hasPassword.value = st.has_password
  } catch (e: any) {
    message.error(e?.message ?? '读取设置失败')
  } finally {
    loading.value = false
  }
}

// buildPatch sends only the groups this page owns, plus the password when one was
// typed. Omitted sections keep their stored values -- that is the whole reason the
// request fields are pointers on the server.
function buildPatch(): any {
  const patch: any = {
    server: {
      http: { enabled: form.http_enabled, listen: form.http_listen, max_conns: form.http_max_conns },
      socks5: { enabled: form.socks5_enabled, listen: form.socks5_listen, max_conns: form.socks5_max_conns },
      admin: {
        listen: form.admin_listen,
        max_ws_conns: form.admin_max_ws_conns,
        metrics_enabled: form.metrics_enabled,
        metrics_token: form.metrics_token,
      },
    },
    pool: {
      rotation: form.rotation,
      max_entries: form.pool_max_entries,
      max_fails: form.max_fails,
      fail_cooldown_secs: form.fail_cooldown_secs,
      fixed_max_fails: form.fixed_max_fails,
      fixed_fail_cooldown_secs: form.fixed_fail_cooldown_secs,
      max_leases_per_hour: form.max_leases_per_hour,
      max_leases_per_day: form.max_leases_per_day,
      tunnel_idle_secs: form.tunnel_idle_secs,
      tunnel_first_byte_secs: form.tunnel_first_byte_secs,
      tunnel_stall_secs: form.tunnel_stall_secs,
      prefer_socks5_for_https: form.prefer_socks5_for_https,
      rotate_before_expiry_ms: form.rotate_before_expiry_ms,
      max_connection_lifetime_secs: form.max_connection_lifetime_secs,
    },
    dial: {
      total_timeout_ms: form.total_timeout_ms,
      tcp_timeout_ms: form.tcp_timeout_ms,
      attempt_timeout_ms: form.attempt_timeout_ms,
      hedge_delay_ms: form.hedge_delay_ms,
      max_attempts: form.max_attempts,
      fallback: form.dial_fallback,
      strategy: form.dial_strategy,
    },
    refresh: {
      mode: form.refresh_mode,
      generation_ttl_secs: form.generation_ttl_secs,
      prefetch_lead_secs: form.prefetch_lead_secs,
      strict_wait_secs: form.strict_wait_secs,
    },
    stats: {
      persist: form.stats_persist,
      retain_minutes: form.stats_retain_minutes,
    },
    // The rule lists are deliberately omitted: the hijack page owns them, and sending a
    // stale copy from here would overwrite whatever was added there. The three fields
    // below are listener/filter settings this page does own.
    transparent: {
      enabled: form.transparent_enabled,
      listen: form.transparent_listen,
      driver: form.transparent_driver,
      sni_sniff: form.transparent_sni_sniff,
      max_connections: form.transparent_max_connections,
      // Parsed here, not sent as text: the server validates CIDRs and port ranges and
      // rejects the whole save on a bad one, which is the right place for that check.
      exclude_targets: splitList(form.exclude_targets_text),
      exclude_ports: splitList(form.exclude_ports_text).map(Number).filter((n) => Number.isFinite(n)),
    },
    pool_mode: form.pool_mode,
    fixed: {
      removal_mode: form.removal_mode,
      recycle_retention_secs: form.recycle_retention_hours * 3600,
      fetch_url: form.fetch_url.trim(),
    },
    check: {
      enabled: form.check_enabled,
      depth: form.check_depth,
      interval_secs: form.check_interval_secs,
      concurrency: form.check_concurrency,
      timeout_ms: form.check_timeout_ms,
      fail_threshold: form.check_fail_threshold,
      canary: form.check_canary,
      retest_valid: form.check_retest_valid,
      canary_probe: form.check_canary_probe,
      cooldown_secs: form.check_cooldown_secs,
      min_interval_secs: form.check_min_interval_secs,
    },
    probe: { mode: form.probe_mode },
    logging: { level: form.log_level },
  }

  // Proxy entry credentials only. The panel password has its own endpoint
  // (/api/auth/password) because it lives in schema_meta, not in the settings row --
  // sending it here would be accepted by the decoder, dropped, and reported as
  // "全部设置已生效".
  patch.server.auth = {
    enabled: form.proxy_auth_enabled,
    username: form.proxy_auth_username.trim() || 'u',
  }
  if (form.proxy_auth_password.trim()) {
    patch.server.auth.password = form.proxy_auth_password
  }
  return patch
}

// savePanelPassword posts to the dedicated endpoint, which writes the bcrypt hash and
// mints a fresh session cookie so the operator is not logged out by their own
// action.
async function savePanelPassword() {
  if (savingPanelPassword.value) return
  const pw = form.panel_password.trim()
  if (!pw) {
    message.warning('请输入新的面板密码')
    return
  }
  if (pw.length < 6) {
    message.warning('面板密码至少 6 位')
    return
  }
  if (pw !== form.panel_password2.trim()) {
    message.warning('两次输入的密码不一致')
    return
  }
  savingPanelPassword.value = true
  try {
    const res = await api.setAdminPassword('', pw)
    hasPassword.value = true
    form.panel_password = ''
    form.panel_password2 = ''
    message.success(res.note || '面板密码已更新')
  } catch (e: any) {
    message.error(e?.message ?? '修改面板密码失败')
  } finally {
    savingPanelPassword.value = false
  }
}

async function logoutEverywhere() {
  try {
    await api.logout(true)
    message.success('所有会话已失效，请重新登录')
    window.location.hash = '#/login'
    window.location.reload()
  } catch (e: any) {
    message.error(e?.message ?? '操作失败')
  }
}

// ---- config export / import ---- //
const importing = ref(false)
const importFile = ref<HTMLInputElement | null>(null)

function pickImport() {
  importFile.value?.click()
}

async function onImportFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  // Reset immediately so picking the same file twice fires change again.
  input.value = ''
  if (!file) return
  if (importing.value) return
  importing.value = true
  try {
    const text = await file.text()
    const res = await api.importConfig(text)
    message.success(res.note || '已导入')
    // Reload rather than patching the form by hand: the import replaced the whole
    // document, and rebuilding it locally would be a second implementation of the merge.
    await load()
  } catch (e: any) {
    message.error(e?.message ?? '导入失败')
  } finally {
    importing.value = false
  }
}

async function save() {
  // Double-click guard. The button is disabled while saving, but a keyboard submit
  // bypasses that, and two concurrent PUTs would have the second one overwrite the
  // first with a patch built from the same stale form.
  if (saving.value) return
  saving.value = true
  needRestart.value = []
  try {
    const res = await api.saveSettings(buildPatch())
    needRestart.value = res.need_restart ?? []
    // Saving here settles whatever the other tab had changed, from this tab's point of view:
    // the notification is no longer news.
    changedElsewhere.value = false
    if (form.proxy_auth_password.trim()) hasProxyAuth.value = true
    form.proxy_auth_password = ''

    // The wording here matters and has been wrong before: saying "全部设置已生效"
    // when some fields only apply after a restart is the exact defect this message
    // exists to avoid.
    if (needRestart.value.length === 0) {
      message.success('已生效')
    } else {
      message.warning(`部分设置已生效；以下需重启程序：${needRestart.value.join('、')}`)
    }

    // Reloading is part of "saved": the form must show what the server actually
    // stored, not what was typed. But it runs OUTSIDE the try that reports success,
    // because the PUT has already committed by this point -- a failed refresh does
    // not un-save anything, and reporting "保存失败" for it would be a lie that makes
    // the operator save again over a value that is already correct.
    try {
      await live.refreshNow()
      await load()
    } catch (e: any) {
      message.warning(
        '设置已保存，但页面刷新失败（' +
          (e?.message ?? '未知错误') +
          '）；显示的可能仍是旧值，请按 F5 重新加载后再确认',
      )
    }
  } catch (e: any) {
    message.error(e?.message ?? '保存失败')
  } finally {
    saving.value = false
  }
}

const restartText = computed(() =>
  needRestart.value.length ? `需重启：${needRestart.value.join('、')}` : '',
)

// reloadAfterExternalChange discards the form and re-reads, on the operator's instruction.
async function reloadAfterExternalChange() {
  changedElsewhere.value = false
  await load()
}

// The panel password can be changed from another tab, and the auth state decides whether the
// form offers "set a password" or "change it". Subscribing keeps that honest without polling.
//
// Only has_password is taken from the push. Everything else on this page is a form the
// operator is editing: overwriting it with a push would discard a half-typed value, which is
// the failure mode that makes a settings page untrustworthy.
let offConfig: (() => void) | null = null

async function refreshAuthState() {
  try {
    const st = await api.authState()
    hasPassword.value = st.has_password
  } catch {
    // A failed read leaves the previous answer, which is the last thing the server actually
    // said. Blanking it would claim "no password" -- the more dangerous of the two wrong
    // answers, because it hides that a login is required.
  }
}

// changedElsewhere is set when another tab saved settings.
//
// The form is NOT reloaded underneath the operator. A push that rewrote the fields would
// discard a half-typed value, and the operator would then save a patch built from someone
// else's numbers without ever seeing them. Announcing it and offering a reload puts the
// decision where it belongs.
const changedElsewhere = ref(false)

onMounted(() => {
  offConfig = link.subscribe('config', (data: any) => {
    // The panel password lives outside the form, so the flag can be refreshed safely.
    void refreshAuthState()
    // The handshake banner ("ready") is not a change; only a real save sets this.
    if (data && data.changed) changedElsewhere.value = true
  })
  void load()
})

onUnmounted(() => {
  offConfig?.()
  offConfig = null
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1 class="page-title">设置</h1>
        <p class="page-sub">
          改动保存后写入数据库并立即应用。监听地址这类需要重新绑定端口的设置会明确标出"需重启"。
        </p>
      </div>
      <div class="flex items-center gap-2">
        <span v-if="restartText" class="text-xs text-warn">{{ restartText }}</span>
        <button class="btn btn-primary" :disabled="saving || loading" @click="save">
          {{ saving ? '保存中…' : '保存' }}
        </button>
      </div>
    </div>

    <!-- Another tab saved while this form was open.
         Announced rather than applied: silently reloading would discard whatever is being
         typed, and leaving it unsaid would make the next save here overwrite the other tab's
         change with a patch built from stale values. -->
    <div
      v-if="changedElsewhere"
      class="mb-3 flex items-center gap-3 rounded-lg border border-warn bg-warn-soft px-4 py-2 text-xs text-warn"
    >
      <span class="flex-1">另一个标签页刚刚修改了设置。这里显示的可能已过期。</span>
      <button class="btn" @click="reloadAfterExternalChange">重新载入</button>
    </div>

    <div v-if="loading" class="card py-10"><NSpin size="small" /></div>

    <div v-else class="space-y-3">
      <!-- Listeners -->
      <section class="card">
        <button class="mb-1 flex w-full items-baseline justify-between" @click="expanded.listen = !expanded.listen">
          <h2 class="text-sm font-semibold text-text">监听地址</h2>
          <span class="text-xs text-muted">{{ expanded.listen ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.listen" class="mt-3 grid gap-3 md:grid-cols-3">
          <div>
            <label class="mb-1 flex items-center gap-2 text-xs text-muted">
              <input v-model="form.http_enabled" type="checkbox" /> HTTP 代理
            </label>
            <input v-model="form.http_listen" class="input mono text-xs" />
            <label class="mb-1 mt-2 block text-xs text-muted">并发连接上限（0 = 不限）</label>
            <input v-model.number="form.http_max_conns" type="number" min="0" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 flex items-center gap-2 text-xs text-muted">
              <input v-model="form.socks5_enabled" type="checkbox" /> SOCKS5 代理
            </label>
            <input v-model="form.socks5_listen" class="input mono text-xs" />
            <label class="mb-1 mt-2 block text-xs text-muted">并发连接上限（0 = 不限）</label>
            <input v-model.number="form.socks5_max_conns" type="number" min="0" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">管理面板</label>
            <input v-model="form.admin_listen" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">面板实时连接上限</label>
            <input
              v-model.number="form.admin_max_ws_conns"
              type="number"
              class="input mono text-xs"
            />
          </div>
          <div>
            <label class="mb-1 flex items-center gap-2 text-xs text-muted">
              <input v-model="form.metrics_enabled" type="checkbox" /> 提供 Prometheus 指标
            </label>
            <input
              v-model="form.metrics_token"
              class="input mono text-xs"
              placeholder="访问令牌（开启后必填）"
            />
          </div>
        </div>
        <p class="mt-2 text-[11px] leading-relaxed text-muted">
          并发连接上限是这个入口最多同时保持多少条连接，超出时新连接会被直接拒绝
          （HTTP 回 503，SOCKS5 直接断开），而不是排队等待。不设上限时，一个端口扫描
          就能耗尽进程的文件句柄，那时面板也会一起打不开。立即生效。
        </p>
        <p class="mt-2 text-[11px] leading-relaxed text-muted">
          「Prometheus 指标」默认关闭：`/metrics` 曾经不需要登录就能读取，是唯一绕过面板密码的
          数据接口。开启后它只认这里填的令牌（和面板密码不同——采集配置在另一台机器上，
          泄露了不应该连面板一起交出去）。
        </p>
        <p class="mt-2 text-[11px] leading-relaxed text-muted">
          改监听地址需要重启程序（端口要重新绑定）。面板监听在非回环地址时必须设置密码，
          否则同网段的人能读到你上游代理的账号。
        </p>
        <p class="mt-2 text-[11px] leading-relaxed text-muted">
          「实时连接上限」限制同时打开的面板标签页数量，立即生效。每条连接每秒推送一次，
          不设上限时一个已登录的脚本能开任意多条，把面板拖到打不开。超出时新连接会收到提示，
          而不是连上后静默不更新。
        </p>
      </section>

      <!-- Panel login password. Kept out of the settings form on purpose: it is a
           bcrypt hash in the database, not a settings field. -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.auth = !expanded.auth"
        >
          <h2 class="text-sm font-semibold text-text">面板登录密码</h2>
          <span class="text-xs text-muted">{{ expanded.auth ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.auth" class="mt-3 space-y-3">
          <p class="text-xs leading-relaxed text-muted">
            只决定<strong class="text-text">谁能打开这个面板</strong>，与代理客户端无关。
            当前状态：{{ hasPassword ? '已设置密码，打开面板需要登录' : '未设置密码' +
              (form.admin_listen.includes('127.0.0.1') ? '（仅本机可访问，无需登录）' : '') }}。
          </p>
          <div class="grid gap-3 md:grid-cols-2">
            <div>
              <label class="mb-1 block text-xs text-muted">新密码（至少 6 位）</label>
              <input
                v-model="form.panel_password"
                type="password"
                class="input text-sm"
                autocomplete="new-password"
                placeholder="留空不修改"
              />
            </div>
            <div>
              <label class="mb-1 block text-xs text-muted">确认新密码</label>
              <input
                v-model="form.panel_password2"
                type="password"
                class="input text-sm"
                autocomplete="new-password"
                placeholder="再输一次"
              />
            </div>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button
              class="btn btn-primary text-xs"
              :disabled="savingPanelPassword"
              @click="savePanelPassword"
            >
              {{ savingPanelPassword ? '保存中…' : '修改面板密码' }}
            </button>
            <button class="btn text-xs" @click="logoutEverywhere">
              退出所有会话
            </button>
            <span class="text-[11px] text-muted">
              改密码会自动失效所有旧会话；这里用于「怀疑泄露但不想改密码」。
            </span>
          </div>
        </div>
      </section>

      <!-- Proxy entry authentication: a different thing from the panel password. -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.proxyAuth = !expanded.proxyAuth"
        >
          <h2 class="text-sm font-semibold text-text">代理入口鉴权</h2>
          <span class="text-xs text-muted">{{ expanded.proxyAuth ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.proxyAuth" class="mt-3 space-y-3">
          <p class="text-xs leading-relaxed text-muted">
            决定<strong class="text-text">哪些客户端能用 HTTP / SOCKS5 端口</strong>，
            与面板登录无关。监听在本机以外时建议启用。
          </p>
          <label class="flex items-center gap-2 text-xs text-muted">
            <input v-model="form.proxy_auth_enabled" type="checkbox" />
            启用代理入口鉴权
          </label>
          <div v-if="form.proxy_auth_enabled" class="grid gap-3 md:grid-cols-2">
            <div>
              <label class="mb-1 block text-xs text-muted">用户名</label>
              <input v-model="form.proxy_auth_username" class="input mono text-xs" />
            </div>
            <div>
              <label class="mb-1 block text-xs text-muted">
                密码{{ hasProxyAuth ? '（已设置，留空不修改）' : '' }}
              </label>
              <input
                v-model="form.proxy_auth_password"
                type="password"
                class="input text-sm"
                autocomplete="new-password"
                placeholder="留空不修改"
              />
            </div>
          </div>
          <p class="text-[11px] leading-relaxed text-muted">
            这一组随「保存」生效。面板监听在非回环地址时必须启用鉴权，
            否则同网段的人能直接拿你的代理当跳板。
          </p>
        </div>
      </section>

      <!-- Pool -->
      <section class="card">
        <button class="mb-1 flex w-full items-baseline justify-between" @click="expanded.pool = !expanded.pool">
          <h2 class="text-sm font-semibold text-text">代理池与轮换</h2>
          <span class="text-xs text-muted">{{ expanded.pool ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.pool" class="mt-3 grid gap-3 md:grid-cols-2">
          <div>
            <label class="mb-1 block text-xs text-muted">选路模式</label>
            <select v-model="form.pool_mode" class="input text-sm">
              <option value="fixed_first">固定优先</option>
              <option value="dynamic_first">动态优先</option>
              <option value="fixed_only">仅固定</option>
              <option value="dynamic_only">仅动态</option>
            </select>
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">客户端轮换策略</label>
            <select v-model="form.rotation" class="input text-sm">
              <option value="sticky">粘性（同一客户端保持同一 IP）</option>
              <option value="per_client">按客户端</option>
              <option value="per_connection">每条连接换</option>
            </select>
          </div>
        </div>
        <div v-if="expanded.pool" class="mt-3 grid gap-3 md:grid-cols-4">
          <div>
            <label class="mb-1 block text-xs text-muted">池内动态 IP 上限</label>
            <input
              v-model.number="form.pool_max_entries"
              type="number"
              min="1"
              class="input mono text-xs"
            />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">动态池失败阈值</label>
            <input v-model.number="form.max_fails" type="number" min="1" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">动态池冷却 (秒)</label>
            <input v-model.number="form.fail_cooldown_secs" type="number" min="1" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">固定池失败阈值</label>
            <input v-model.number="form.fixed_max_fails" type="number" min="1" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">固定池冷却 (秒)</label>
            <input v-model.number="form.fixed_fail_cooldown_secs" type="number" min="1" class="input mono text-xs" />
          </div>
        </div>
        <p v-if="expanded.pool" class="mt-2 text-[11px] leading-relaxed text-muted">
          「粘性」对登录类站点最友好：同一个客户端在 IP 有效期内一直用同一个出口。
        </p>
        <p v-if="expanded.pool" class="mt-1 text-[11px] leading-relaxed text-muted">
          「池内动态 IP 上限」限制的是<strong>接受</strong>多少条，不是请求多少条。提取源如果忽略
          <code class="mono">num</code> 参数返回了完整列表，多出来的新 IP 会被丢弃并记一条日志。
          丢的是新来的，不是已经在用的——验证过能用的 IP 比没试过的值钱。
        </p>
        <p v-if="expanded.pool" class="mt-1 text-[11px] leading-relaxed text-muted">
          失败阈值决定连续失败几次后暂停使用该上游。短效 IP 一次失败基本就是死了（默认 1）；
          固定代理是你自己的服务器，一次失败更可能是目标站点拒绝连接，默认容忍 3 次。
        </p>

        <div v-if="expanded.pool" class="mt-3 grid gap-3 md:grid-cols-3">
          <div>
            <label class="mb-1 block text-xs text-muted">每小时租用上限</label>
            <input v-model.number="form.max_leases_per_hour" type="number" min="0" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">每天租用上限</label>
            <input v-model.number="form.max_leases_per_day" type="number" min="0" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">手动探测模式</label>
            <select v-model="form.probe_mode" class="input text-sm">
              <option value="tcp">tcp：真实连接一次，能证明不可达</option>
              <option value="syn">syn：只发 SYN，不会被当成一次请求（需要管理员权限）</option>
              <option value="none">none：不探测</option>
            </select>
          </div>
        </div>
        <p v-if="expanded.pool" class="mt-1 text-[11px] leading-relaxed text-muted">
          租用上限填 <span class="mono">0</span> 表示不限。这是本页唯一允许填 0 的数字项：
          短效 IP 按次计费，设置上限可以在供应商账单失控前拦住它。
          探测模式只影响「手动探测」按钮，不影响真实流量：<span class="mono">none</span>
          时会立刻返回占位结果，<span class="mono">syn</span> 需要管理员权限，没有权限时会退回
          <span class="mono">tcp</span>。
        </p>
      </section>

      <!-- Dial budget -->
      <section class="card">
        <button class="mb-1 flex w-full items-baseline justify-between" @click="expanded.dial = !expanded.dial">
          <h2 class="text-sm font-semibold text-text">拨号预算</h2>
          <span class="text-xs text-muted">{{ expanded.dial ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.dial" class="mt-3">
          <label class="mb-1 block text-xs text-muted">一个请求怎么走多个代理</label>
          <select v-model="form.dial_strategy" class="input text-sm">
            <option value="hedge">并发择优（同时试多个，最快响应的那个胜出）</option>
            <option value="sequential">顺序尝试（同一时刻只用一个代理）</option>
          </select>
          <p v-if="form.dial_strategy === 'sequential'" class="mt-1 text-[11px] leading-relaxed text-muted">
            同一个请求在任何时刻只经过一个代理；它失败了才换下一个，总时长仍受总预算约束。
            目标站只会看到一次请求——需要一次性验证码、或按并发连接计数的接口必须用这个模式。
            代价是慢：一个代理要等满超时才算失败，整体比并发择优更慢。
          </p>
          <p v-else class="mt-1 text-[11px] leading-relaxed text-muted">
            首个代理静默超过 hedge 间隔就并行试下一个，最快成功的胜出。
            <strong>同一个请求可能同时到达多个目标</strong>：只认第一次请求的接口（一次性验证码、
            限并发接口）会因此报错，那类请求请改用顺序尝试。
          </p>
        </div>
        <div v-if="expanded.dial" class="mt-3 grid gap-3 md:grid-cols-3">
          <div>
            <label class="mb-1 block text-xs text-muted">总预算 (ms)</label>
            <input v-model.number="form.total_timeout_ms" type="number" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">TCP 连接 (ms)</label>
            <input v-model.number="form.tcp_timeout_ms" type="number" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">单次尝试 (ms)</label>
            <input v-model.number="form.attempt_timeout_ms" type="number" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">
              hedge 间隔 (ms){{ form.dial_strategy === 'sequential' ? '（该模式下不使用）' : '' }}
            </label>
            <input
              v-model.number="form.hedge_delay_ms"
              type="number"
              class="input mono text-xs"
              :disabled="form.dial_strategy === 'sequential'"
            />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">最多尝试次数</label>
            <input v-model.number="form.max_attempts" type="number" class="input mono text-xs" />
          </div>
        </div>
        <div v-if="expanded.dial" class="mt-3 grid gap-3 md:grid-cols-3">
          <div>
            <label class="mb-1 block text-xs text-muted">池空时</label>
            <select v-model="form.dial_fallback" class="input text-sm">
              <option value="fail">快速失败（返回 502，不泄露真实 IP）</option>
              <option value="direct">直连（会暴露真实 IP）</option>
            </select>
          </div>
        </div>
        <p
          v-if="expanded.dial && form.dial_strategy === 'hedge'"
          class="mt-2 text-[11px] leading-relaxed text-muted"
        >
          间隔调大更省钱（更少的 IP 被碰到），但必须小于总预算，否则最后一次尝试在客户端放弃之后才开始。
        </p>
        <p v-if="expanded.dial && form.dial_fallback === 'direct'" class="mt-1 text-[11px] leading-relaxed text-warn">
          当前是<strong>直连</strong>：代理池为空时会用本机真实 IP 发出请求。计费上限触发时这个回退<em>不会</em>生效
          —— 那条流量正是上限要约束的。
        </p>
      </section>

      <!-- Tunnel watchdogs. Documented as applying to all three entries and hot-reloadable,
           with no input anywhere before this. -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.tunnel = !expanded.tunnel"
        >
          <h2 class="text-sm font-semibold text-text">隧道看门狗</h2>
          <span class="text-xs text-muted">{{ expanded.tunnel ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.tunnel" class="mt-3 grid gap-3 md:grid-cols-3">
          <div>
            <label class="mb-1 block text-xs text-muted">空闲超时 (秒)</label>
            <input v-model.number="form.tunnel_idle_secs" type="number" min="1" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">首字节超时 (秒)</label>
            <input v-model.number="form.tunnel_first_byte_secs" type="number" min="0" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">卡顿超时 (秒)</label>
            <input v-model.number="form.tunnel_stall_secs" type="number" min="0" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">连接最长存活 (秒，0=不限)</label>
            <input v-model.number="form.max_connection_lifetime_secs" type="number" min="0" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">粘性出口提前换新 (ms，0=关闭)</label>
            <input v-model.number="form.rotate_before_expiry_ms" type="number" min="0" class="input mono text-xs" />
          </div>
          <label class="flex items-end gap-2 pb-1.5 text-xs text-muted">
            <input v-model="form.prefer_socks5_for_https" type="checkbox" />
            443 目标优先走 SOCKS5
          </label>
        </div>
        <p v-if="expanded.tunnel" class="mt-2 text-[11px] leading-relaxed text-muted">
          三个入口（HTTP / SOCKS5 / 透明）都读这三个值。<strong>首字节</strong>管「客户端说了话、上游一个字节都没回」，
          <strong>卡顿</strong>管「回了一点然后卡住」（TLS 握手走到一半）。它们与总预算独立，到点强制断开。
        </p>
      </section>

      <!-- Generation refresh. -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.refresh = !expanded.refresh"
        >
          <h2 class="text-sm font-semibold text-text">代次刷新</h2>
          <span class="text-xs text-muted">{{ expanded.refresh ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.refresh" class="mt-3 grid gap-3 md:grid-cols-4">
          <div>
            <label class="mb-1 block text-xs text-muted">模式</label>
            <select v-model="form.refresh_mode" class="input text-sm">
              <option value="prefetch">prefetch（提前取，请求不等待）</option>
              <option value="strict">strict（整代到期才取，会挂起）</option>
            </select>
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">一批有效期 (秒)</label>
            <input v-model.number="form.generation_ttl_secs" type="number" min="1" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">提前量 (秒，仅 prefetch)</label>
            <input v-model.number="form.prefetch_lead_secs" type="number" min="0" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">strict 最长等待 (秒)</label>
            <input v-model.number="form.strict_wait_secs" type="number" min="1" class="input mono text-xs" />
          </div>
        </div>
        <p v-if="expanded.refresh" class="mt-2 text-[11px] leading-relaxed text-muted">
          两种模式下都有一条铁律：<strong>代次到期只影响新连接</strong>，绝不切断已建立的隧道。
          strict 的最长等待会被总预算裁剪——它是在总预算内部等待，不是在总预算之外。
        </p>
      </section>

      <!-- Statistics retention. -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.stats = !expanded.stats"
        >
          <h2 class="text-sm font-semibold text-text">统计</h2>
          <span class="text-xs text-muted">{{ expanded.stats ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.stats" class="mt-3 grid gap-3 md:grid-cols-2">
          <label class="flex items-end gap-2 pb-1.5 text-xs text-muted">
            <input v-model="form.stats_persist" type="checkbox" />
            日租约计数落盘（重启后保留，便于对账供应商后台）
          </label>
          <div>
            <label class="mb-1 block text-xs text-muted">时间序列保留（分钟）</label>
            <input v-model.number="form.stats_retain_minutes" type="number" min="1" class="input mono text-xs" />
          </div>
        </div>
      </section>

      <!-- Hijack driver listener and filter. The rule lists live on the hijack page. -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.hijack = !expanded.hijack"
        >
          <h2 class="text-sm font-semibold text-text">透明劫持（监听与过滤）</h2>
          <span class="text-xs text-muted">{{ expanded.hijack ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.hijack" class="mt-3 grid gap-3 md:grid-cols-2">
          <label class="flex items-end gap-2 pb-1.5 text-xs text-muted">
            <input v-model="form.transparent_enabled" type="checkbox" />
            启用透明劫持（需重启）
          </label>
          <label class="flex items-end gap-2 pb-1.5 text-xs text-muted">
            <input v-model="form.transparent_sni_sniff" type="checkbox" />
            嗅探 SNI / Host（让上游看到域名而不是 IP）
          </label>
          <div>
            <label class="mb-1 block text-xs text-muted">透明入口监听</label>
            <input v-model="form.transparent_listen" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">驱动</label>
            <select v-model="form.transparent_driver" class="input text-sm">
              <option value="auto">auto（等同 netfilter）</option>
              <option value="netfilter">netfilter</option>
            </select>
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">最大并发劫持连接</label>
            <input v-model.number="form.transparent_max_connections" type="number" min="1" class="input mono text-xs" />
          </div>
          <div class="md:col-span-2">
            <label class="mb-1 block text-xs text-muted">
              排除目标网段（CIDR，逗号分隔；这些目标永远直连）
            </label>
            <input v-model="form.exclude_targets_text" class="input mono text-xs"
                   placeholder="127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16" />
          </div>
          <div class="md:col-span-2">
            <label class="mb-1 block text-xs text-muted">
              排除目标端口（逗号分隔；例如 135, 139, 445, 3389）
            </label>
            <input v-model="form.exclude_ports_text" class="input mono text-xs" placeholder="135, 139, 445, 3389" />
          </div>
        </div>
        <p v-if="expanded.hijack" class="mt-2 text-[11px] leading-relaxed text-muted">
          进程规则在「劫持」页维护；这一页只管监听地址与过滤器。
          两边写的是同一份配置，所以这一页不发送规则列表，否则保存时会用旧值覆盖你刚加的规则。
        </p>
      </section>

      <!-- Fixed pool policy -->
      <section class="card">
        <button class="mb-1 flex w-full items-baseline justify-between" @click="expanded.fixed = !expanded.fixed">
          <h2 class="text-sm font-semibold text-text">固定池失效处理</h2>
          <span class="text-xs text-muted">{{ expanded.fixed ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.fixed" class="mt-3 grid gap-3 md:grid-cols-2">
          <div>
            <label class="mb-1 block text-xs text-muted">连续失败达到阈值后</label>
            <select v-model="form.removal_mode" class="input text-sm">
              <option value="soft">禁用（保留地址，随时恢复）</option>
              <option value="recycle">移入回收站（保留 N 天后删除）</option>
              <option value="hard">直接删除</option>
            </select>
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">
              回收站保留（小时，0 = 永不清理）
            </label>
            <input
              v-model.number="form.recycle_retention_hours"
              type="number"
              min="0"
              class="input mono text-xs"
            />
          </div>
          <div class="md:col-span-2">
            <label class="mb-1 block text-xs text-muted">
              固定池拉取地址（可选，留空则不显示「重新拉取」按钮）
            </label>
            <input
              v-model="form.fetch_url"
              class="input mono text-xs"
              placeholder="https://example.com/proxies.txt?token=..."
            />
          </div>
        </div>
        <p v-if="expanded.fixed" class="mt-2 text-[11px] leading-relaxed text-muted">
          默认「回收站」而不是直接删除：误判时还能在保留期内恢复。填 0 表示永不清理。
        </p>
        <p v-if="expanded.fixed" class="mt-1 text-[11px] leading-relaxed text-muted">
          一次性拉取：填了地址后，代理池页会出现「重新拉取」按钮，点一次拉一次。
          不做定时同步——固定池是你维护的列表，定时重拉会和手工编辑互相打架。
          地址里的密钥在日志和错误信息里会被隐去。
        </p>
      </section>

      <!-- Check scheduler -->
      <section class="card">
        <button class="mb-1 flex w-full items-baseline justify-between" @click="expanded.check = !expanded.check">
          <h2 class="text-sm font-semibold text-text">固定池检测</h2>
          <span class="text-xs text-muted">{{ expanded.check ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.check" class="mt-3 grid gap-3 md:grid-cols-3">
          <label class="flex items-end gap-2 pb-1.5 text-xs text-muted">
            <input v-model="form.check_enabled" type="checkbox" />
            启用定时检测
          </label>
          <div>
            <label class="mb-1 block text-xs text-muted">检测深度</label>
            <select v-model="form.check_depth" class="input text-sm">
              <option value="protocol">协议握手（准确，推荐）</option>
              <option value="tcp">仅端口（快，会漏判）</option>
            </select>
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">间隔（秒）</label>
            <input v-model.number="form.check_interval_secs" type="number" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">并发</label>
            <input v-model.number="form.check_concurrency" type="number" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">单个超时 (ms)</label>
            <input v-model.number="form.check_timeout_ms" type="number" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">连续失败阈值</label>
            <input v-model.number="form.check_fail_threshold" type="number" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">canary 目标</label>
            <input v-model="form.check_canary" class="input mono text-xs" />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">最小间隔（秒）</label>
            <input
              v-model.number="form.check_min_interval_secs"
              type="number"
              class="input mono text-xs"
            />
          </div>
          <div>
            <label class="mb-1 block text-xs text-muted">自动停用后多久重新检测（秒）</label>
            <input
              v-model.number="form.check_cooldown_secs"
              type="number"
              min="1"
              class="input mono text-xs"
            />
          </div>
          <label class="flex items-end gap-2 pb-1.5 text-xs text-muted">
            <input v-model="form.check_retest_valid" type="checkbox" />
            每轮也复检正常条目
          </label>
          <label class="flex items-end gap-2 pb-1.5 text-xs text-muted">
            <input v-model="form.check_canary_probe" type="checkbox" />
            检测前先自测 canary 可达
          </label>
        </div>
        <p v-if="expanded.check" class="mt-2 text-[11px] leading-relaxed text-muted">
          「协议握手」会对每个代理发起一次真实外连，走的是你自己的代理流量（不产生短效 IP 计费）。
          关闭「复检正常条目」可以大幅降低流量。
        </p>
        <p v-if="expanded.check" class="mt-2 text-[11px] leading-relaxed text-muted">
          「自动停用后多久重新检测」只作用于检测器自己停用的代理：到期后会自动再测一次，
          通过就恢复。你在代理池页手动点「停用」的代理不会自动恢复——那取决于你的意图，
          不是检测结果。
        </p>
        <p v-if="expanded.check" class="mt-2 text-[11px] leading-relaxed text-muted">
          「最小间隔」是间隔的下限，填得比它小会被抬到这个值并在启动时提示。
          <br />
          「检测前先自测」先直连确认 canary 可达，不可达时本轮自动降级为「仅端口」。
          否则被墙的目标会让<strong class="text-text">每一个</strong>代理都显示协议失败。
        </p>
      </section>

      <!-- Extraction sources. Has its own endpoint and its own save button: the
           form submits the whole list, and a stale settings tab must not be able to
           blank it as a side effect of saving something unrelated. -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.sources = !expanded.sources"
        >
          <h2 class="text-sm font-semibold text-text">提取源（动态池）</h2>
          <span class="text-xs text-muted">{{ expanded.sources ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.sources" class="mt-3">
          <SourcesEditor />
        </div>
        <p v-if="expanded.sources" class="mt-2 text-[11px] leading-relaxed text-muted">
          提取源决定动态池从哪里拿短效 IP。「测试提取」会真实调用一次接口（可能计费），
          并把供应商的原始响应显示出来 —— 白名单没加、格式变了这类问题只有这样才看得见。
        </p>
      </section>

      <!-- Logging -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.logging = !expanded.logging"
        >
          <h2 class="text-sm font-semibold text-text">日志</h2>
          <span class="text-xs text-muted">{{ expanded.logging ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.logging" class="mt-3">
          <label class="mb-1 block text-xs text-muted">级别</label>
          <select v-model="form.log_level" class="input w-auto text-sm">
            <option value="debug">debug</option>
            <option value="info">info</option>
            <option value="warn">warn</option>
            <option value="error">error</option>
          </select>
        </div>
      </section>

      <!-- Config export / import -->
      <section class="card">
        <button
          class="mb-1 flex w-full items-baseline justify-between"
          @click="expanded.backup = !expanded.backup"
        >
          <h2 class="text-sm font-semibold text-text">配置备份</h2>
          <span class="text-xs text-muted">{{ expanded.backup ? '收起' : '展开' }}</span>
        </button>
        <div v-if="expanded.backup" class="mt-3 flex flex-wrap items-center gap-2">
          <!-- HTTP on purpose: a file download needs a URL the browser can navigate to
               with Content-Disposition, which a WebSocket frame cannot provide. -->
          <a class="btn" href="/api/config/export" download>导出配置</a>
          <button class="btn" :disabled="importing" @click="pickImport">
            {{ importing ? '导入中…' : '导入配置' }}
          </button>
          <input
            ref="importFile"
            type="file"
            accept="application/json,.json"
            class="hidden"
            @change="onImportFile"
          />
        </div>
        <p v-if="expanded.backup" class="mt-2 text-[11px] leading-relaxed text-muted">
          导出的文件里<strong>所有密钥都是占位符</strong>：面板密码、指标令牌、代理认证密码、
          提取地址里的 <code>vkey</code>/<code>token</code> 这类参数，以及提取请求的自定义头。
          所以它可以安全地存进版本库或发给人。
        </p>
        <p v-if="expanded.backup" class="mt-1 text-[11px] leading-relaxed text-muted">
          导入时这些占位符会<strong>保留本机原有的值</strong>，不会被写成
          <code>__REDACTED__</code>。也就是说换机器时密码要自己重填一次——这是刻意的：
          能还原密码的文件，本身就是能泄露密码的文件。
        </p>
      </section>
    </div>
  </div>
</template>
