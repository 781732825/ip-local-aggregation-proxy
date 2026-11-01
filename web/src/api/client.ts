// Typed wrappers over the console's RPC surface.
//
// Several transport details are deliberately NOT here:
//
//   - the socket URL. It is derived from window.location by the link module, because an
//     https:// page opening a ws:// socket is blocked as mixed content and the browser gives
//     no useful error -- deriving it is the only way to be correct on both schemes.
//   - reconnection and subscription bookkeeping. Those live in link.ts, so a view that calls
//     refresh() during a reconnect gets a queued call rather than a failed one.
//
// Every method surfaces the server's own message: the settings call returns per-field
// validation text, and a generic "request failed" would hide exactly what needs fixing.
//
// Two methods are the exception and use HTTP (see http() below): login and logout, because a
// session cookie can only be set by an HTTP response header. The file-download link on the
// pool page is the third non-socket path and is a plain <a href>, since the browser must
// navigate to it for the download to happen.

import { link } from './link'

export interface ListenerView {
  enabled: boolean
  listen: string
  // max_conns caps simultaneous client connections. 0 means unlimited.
  max_conns: number
}

// AdminListenerView is ListenerView plus the console-only knobs.
//
// A separate type because the field is not on http or socks5: declaring it on a shared
// interface would let the compiler accept a patch that the server silently ignores.
export interface AdminListenerView extends ListenerView {
  max_ws_conns: number
  // metrics_enabled exposes /metrics; off by default, and the scrape token is separate
  // from the panel password because a Prometheus config lives on another host.
  metrics_enabled: boolean
  metrics_token: string
}

export interface ImportConfigResult {
  ok: boolean
  // redacted lists the fields the file could not carry (passwords, tokens, source keys).
  redacted: string[]
  need_restart: string[]
  note: string
}

// SelfTestResult mirrors admin.SelfTestResult.
export interface SelfTestResult {
  ok: boolean
  target: string
  elapsed_ms: number
  upstream: string
  scheme: string
  direct: boolean
  status_code: number
  body_preview: string
  cost: number
  err: string
  // stage is "acquire" (nothing to route through), "upstream" (the IP failed) or
  // "origin" (the proxy worked, the target did not). Three different fixes.
  stage: 'acquire' | 'upstream' | 'origin' | ''
}

export interface SettingsView {
  server: {
    http: ListenerView
    socks5: ListenerView
    admin: AdminListenerView
    auth: {
      enabled: boolean
      username: string
      // Write-only: present on the way out only. The server never echoes it.
      password?: string
      has_password: boolean
    }
  }
  pool: {
    rotation: string
    // max_entries caps how many dynamic entries the pool holds. refill.batch is what the
    // program asks a source for; this is what it accepts back.
    max_entries: number
    rotate_before_expiry_ms: number
    max_connection_lifetime_secs: number
    // The three tunnel watchdogs. idle is "politely quiet", first_byte is "client spoke
    // and upstream never answered", stall is "answered a little then stopped". They were
    // documented as hot-reloadable and had no input on any page, so the only way to
    // retune them was to edit the SQLite row by hand.
    tunnel_idle_secs: number
    tunnel_first_byte_secs: number
    tunnel_stall_secs: number
    // Route https:// (port 443) through a SOCKS5 upstream when one is in the pool.
    prefer_socks5_for_https: boolean
    max_fails: number
    fail_cooldown_secs: number
    fixed_max_fails: number
    fixed_fail_cooldown_secs: number
    // Spend ceilings. 0 = unlimited, the default.
    max_leases_per_hour: number
    max_leases_per_day: number
  }
  dial: {
    total_timeout_ms: number
    tcp_timeout_ms: number
    attempt_timeout_ms: number
    hedge_delay_ms: number
    max_attempts: number
    // fail | direct. "direct" falls back to the real IP when the pool is empty: the
    // single most consequential switch on this page, and previously unreadable from the
    // panel because the server never sent it.
    fallback: string
    // hedge | sequential. How ONE client request is mapped onto several upstreams.
    //
    //   hedge      - overlap attempts; the first to succeed wins.
    //   sequential - one upstream at a time, moving on only after a failure.
    //
    // Not a performance knob: hedge can deliver the same request to the origin several
    // times, which breaks one-time nonces and rate limits that count concurrency.
    strategy: string
  }
  transparent: {
    // Pointer flags on the server so a partial patch keeps the stored value.
    // The console always renders these as plain booleans.
    enabled: boolean
    listen: string
    driver: string
    // Always present in responses. When saving, omit it unless this page owns
    // the rules, otherwise the server keeps the stored values.
    include_names: string[] | null
    exclude_names: string[]
    exclude_targets: string[]
    exclude_ports: number[]
    sni_sniff: boolean
    max_connections: number
  }
  refresh: {
    mode: string
    generation_ttl_secs: number
    prefetch_lead_secs: number
    strict_wait_secs: number
  }
  probe: { mode: string; timeout_ms: number; concurrency: number }
  stats: { persist: boolean; retain_minutes: number }
  // logging.level is in the view but was missing from this type, so reading it needed
  // an `as any` cast -- and a cast on a settings field is how a load/apply mismatch
  // hides: the compiler stops checking the name against the server's JSON.
  logging: { level: string }
  pool_mode: string
  fixed: {
    removal_mode: string
    recycle_retention_secs: number
    // Where 「重新拉取」 reads from. Empty means the button is hidden.
    fetch_url: string
  }
  check: {
    enabled: boolean
    depth: string
    interval_secs: number
    concurrency: number
    timeout_ms: number
    fail_threshold: number
    canary: string
    retest_valid: boolean
    // canary_probe tests the canary directly before a protocol-depth pass and downgrades
    // to tcp when it is unreachable, so "all my proxies broke" cannot be produced by a
    // firewall that blocks the probe target.
    canary_probe: boolean
    // cooldown_secs is how long a proxy the CHECKER retired waits before the scheduled
    // pass probes it again. Operator-parked proxies never come back on their own.
    cooldown_secs: number
    // min_interval_secs is the floor applied to interval_secs. Editable because a hidden
    // floor made a short interval silently ineffective.
    min_interval_secs: number
  }
}

export interface Bucket {
  ts: number
  requests: number
  success: number
  fail: number
  leases: number
  latency_sum_ms: number
  latency_n: number
  bytes_up: number
  bytes_down: number
}

export interface Generation {
  gen: number
  mode: string
  expires_in_secs: number
  ttl_secs: number
  waiting: number
  prefetching: boolean
  next_ready: boolean
}

export interface DriverStatus {
  enabled: boolean
  driver: string
  state: string
  reason: string
  is_admin: boolean
  assets: Record<string, string>
  processes: ProcessStat[]
  warnings: string[]
  hint: string
  // Processes that can never be hijacked: this program and its ancestors. The
  // panel lists them so a refused rule has a visible reason.
  protected?: Array<{ pid: number; name: string; reason: string }>
}

export interface ProcessStat {
  pid: number
  name: string
  conns: number
  active: number
  last_at: string
  last_dst: string
}

export interface Overview {
  pool: any
  // mode is the pool mode the server is running with. It is a top-level field of the pushed
  // payload, not a property of the snapshot: the snapshot is rebuilt only when the pool
  // changes, while the mode can be switched at any time.
  mode?: string
  totals?: {
    leases_total: number
    leases_today: number
    day_key: string
    last_fetch_at: string
    last_fetch_err: string
  }
  series: Bucket[]
  processes?: Array<{ name: string; conns: number; success: number; fail: number; leases: number }>
  generation: Generation
  driver: DriverStatus
  contention?: { waiting: number; leases_in_use: number; selectable: number }
  uptime_secs: number
}


// ---- v3 console surface ---- //

export interface ProcessInfo {
  pid: number
  name: string
  path: string
  session: number
  has_rule: boolean
}

export interface HijackRule {
  id: number
  kind: string
  pattern: string
  action: string
  note: string
  created_at: number
}

export interface PidRule {
  pid: number
  action: string
  // Always true: the server keeps PID rules in memory only, because the OS
  // recycles PIDs and a stored one would hijack an unrelated future process.
  temp: boolean
}

export interface FixedRow {
  key: string
  scheme: string
  addr: string
  has_auth: boolean
  user?: string
  state: string
  fails_consecutive: number
  fails_total: number
  ok_total: number
  latency_ms: number
  checked_at: number
  removed_at: number
  last_error: string
}

export interface ImportPreview {
  ok: boolean
  preview?: boolean
  parsed?: number
  duplicates?: number
  errors?: Array<{ line_no: number; raw: string; reason: string }>
  sample?: Array<{ key: string; scheme: string; addr: string; has_auth: boolean }>
  added?: number
  updated?: number
}

export interface CheckProgress {
  total: number
  done: number
  ok: number
  failed: number
  running: boolean
  cancelled: boolean
  current?: string
}

export interface CheckResultView {
  key: string
  ok: boolean
  error?: string
}

export interface PoolModeView {
  ok: boolean
  mode: string
}

// ---- auth ---- //

export interface AuthState {
  ok: boolean
  // required: a login is needed (a password is set, or the panel is on a LAN
  // address). false means the loopback single-user case, which must not show a
  // login form.
  required: boolean
  authenticated: boolean
  user: string
  loopback: boolean
  // has_password is authoritative. required alone cannot express "loopback WITH a
  // password": there required is true and loopback is true, so a page inferring
  // "password set" from !loopback renders the wrong state.
  has_password: boolean
}

export interface LoginResult {
  ok: boolean
  user: string
  expires_at: number
}

// ---- extraction sources ---- //

export interface SourceParseJSON {
  list: string
  ip: string
  port: string
  addr: string
}

export interface SourceParse {
  kind: string
  regex: string
  error_patterns: string[]
  json: SourceParseJSON | null
}

export interface SourceView {
  name: string
  type: string
  enabled: boolean | null
  scheme: string
  url: string
  headers: Record<string, string>
  timeout_secs: number | null
  ttl_secs: number | null
  parse: SourceParse
}

export interface SourceTestResult {
  ok: boolean
  elapsed_ms: number
  count: number
  note: string
  sample: Array<{ key: string; scheme: string; addr: string }>
  error?: string
  // The provider's own words, unmodified -- the whole reason this endpoint
  // exists.
  raw?: string
  hint?: string
}

// ApiError is the one error type the UI catches.
//
// It carries the server's message verbatim, because that message IS the product: the
// settings endpoint answers with per-field validation text. `fields` is kept for callers
// that want to highlight a specific input.
export class ApiError extends Error {
  fields: Array<{ field: string; msg: string }>
  constructor(message: string, fields: Array<{ field: string; msg: string }> = []) {
    super(message)
    this.name = 'ApiError'
    this.fields = fields
  }
}

// onUnauthorized is installed by main.ts once the router exists. A module-level callback
// rather than importing the router here keeps this file free of a circular dependency
// (router -> views -> client -> router).
let unauthorizedHandler: (() => void) | null = null

export function onUnauthorized(fn: () => void) {
  unauthorizedHandler = fn
}

// call is the single place a request leaves the browser.
//
// Every method below funnels through it, so the transport is one decision rather than one
// per endpoint. Two behaviours live here and nowhere else:
//
//   - a transport failure becomes ApiError carrying the socket's own wording, so a view that
//     catches ApiError handles both a rejected command and a dead link;
//   - the login case gets a global reaction, because it is the only error that means "this
//     page is no longer valid" rather than "this command failed".
async function call<T>(method: string, params?: any): Promise<T> {
  try {
    return (await link.call<T>(method, params)) as T
  } catch (e: any) {
    const msg: string = e?.message ?? String(e)
    // Recognised by message rather than by status: this transport has no status codes.
    // That is a real coupling, and it is deliberate -- the alternative is a second error
    // channel that only the auth path uses, which is how one of them ends up unhandled.
    if (msg.includes('需要登录') && unauthorizedHandler) {
      unauthorizedHandler()
    }
    throw new ApiError(msg, e?.fields ?? [])
  }
}

// http performs one request to an endpoint that cannot use the socket.
//
// Used by login/logout only. It mirrors call()'s error handling so a view catching ApiError
// does not have to care which transport produced the failure.
async function http<T>(path: string, opts: { method: string; body?: any }): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, {
      method: opts.method,
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    })
  } catch (e: any) {
    // A network failure has no response at all; report it in the same shape the socket path
    // uses so the login form's catch block stays one branch.
    throw new ApiError(e?.message ?? String(e))
  }
  const text = await res.text()
  let body: any = null
  try {
    body = text ? JSON.parse(text) : null
  } catch {
    body = null
  }
  if (!res.ok) {
    throw new ApiError(body?.err ?? text ?? `HTTP ${res.status}`, body?.fields ?? [])
  }
  return body as T
}

export const api = {
  // ---- reads ----
  //
  // Still available even though the live store receives pushes: a page that mounts before
  // the first push needs something to render, and a one-shot read answers immediately.
  overview: () => call<Overview>('overview'),
  pool: () => call<any>('pool'),
  // generation() used to live here. The overview push already carries it, and nothing
  // called this: a second way to read the same number is a second thing to keep in sync.
  settings: () => call<SettingsView>('settings'),

  // saveSettings sends only the groups the page owns. The server merges into the live
  // configuration, validates the result, and answers with what it actually stored plus the
  // fields that need a restart -- so there is no follow-up read to reconcile the form.
  saveSettings: (patch: any) =>
    call<{ ok: boolean; applied: SettingsView; need_restart: string[]; note: string }>(
      'settings.save',
      patch,
    ),

  driverStatus: () => call<DriverStatus>('driver.status'),
  driverStart: () => call<{ ok: boolean; status: DriverStatus }>('driver.start'),
  driverStop: () => call<{ ok: boolean; status: DriverStatus }>('driver.stop'),

  rotate: () => call<{ ok: boolean }>('actions.rotate'),
  refill: () => call<{ ok: boolean; note?: string; in_progress?: boolean }>('actions.refill'),
  // selftest drives one real request through the whole gateway (acquire -> upstream ->
  // target) and reports where it broke. Costs one lease, like any client request.
  selftest: (target?: string) => call<SelfTestResult>('actions.selftest', { target: target ?? '' }),
  // importConfig takes the parsed document rather than a path: the browser has the file,
  // and the server never needs filesystem access to it.
  importConfig: (json: string) =>
    call<ImportConfigResult>('config.import', JSON.parse(json)),
  // probe() used to live here, calling an RPC method the server never exposed. Nothing
  // called it, so the dead route stayed invisible -- a call site would have failed loudly.

  // ---- hijack rules ----
  processList: () => call<{ ok: boolean; processes: ProcessInfo[] }>('processes.list'),
  rules: () => call<{ ok: boolean; rules: HijackRule[] | null; pid_rules: PidRule[] | null }>('rules'),
  addRule: (rule: { kind: string; pattern: string; action: string; note?: string }) =>
    call<{ ok: boolean; rule: HijackRule }>('rules.add', { ...rule, note: rule.note ?? '' }),
  deleteRule: (id: number) => call<{ ok: boolean }>('rules.delete', { id }),
  addPidRule: (pid: number, action: string) =>
    call<{ ok: boolean; note: string }>('rules.pid.add', { pid, action }),
  deletePidRule: (pid: number) => call<{ ok: boolean }>('rules.pid.delete', { pid }),

  // ---- pool mode ----
  poolMode: () => call<PoolModeView>('pool.mode'),
  setPoolMode: (mode: string) => call<PoolModeView>('pool.mode.set', { mode }),

  // ---- fixed pool ----
  fixedProxies: (state?: string) =>
    call<{ ok: boolean; proxies: FixedRow[] | null; file: string }>('fixed.proxies', { state }),
  fetchFixed: (body: { url?: string; default_scheme?: string; headerless?: boolean; commit: boolean }) =>
    call<ImportPreview & { url?: string; bytes?: number; err?: string }>('fixed.fetch', body),
  checkFixedOne: (key: string) =>
    call<{
      ok: boolean
      result: { key: string; ok: boolean; error?: string }
      state: string
      restored: boolean
      latency_ms: number
      note: string
    }>('fixed.check.one', { key }),
  deleteFixed: (key: string) => call<{ ok: boolean }>('fixed.delete', { key }),
  importFixed: (body: {
    text: string
    default_scheme?: string
    columns?: Record<string, number>
    headerless?: boolean
    commit: boolean
  }) => call<ImportPreview>('fixed.import', body),
  checkFixed: (body: { scope: string; keys?: string[]; depth?: string }) =>
    call<{ ok: boolean; started: number; note: string }>('fixed.check', { ...body, keys: body.keys ?? [] }),
  checkProgress: () =>
    call<{ ok: boolean; progress: CheckProgress; results: CheckResultView[] | null }>('fixed.check.progress'),
  fixedAction: (action: string, keys: string[], scope?: string) =>
    call<{ ok: boolean; affected: number }>('fixed.action', { action, keys, scope: scope ?? '' }),
  cancelCheck: () => call<{ ok: boolean; cancelled: boolean; note: string }>('fixed.check.cancel'),

  // ---- auth ----
  authState: () => call<AuthState>('auth.state'),

  // login and logout are the two calls that stay on HTTP.
  //
  // Both need to set or clear a cookie, and a cookie is an HTTP response header. A WebSocket
  // upgrade answers 101 and then owns the socket, so there is nowhere left to attach one. The
  // alternatives -- returning a bearer token in an RPC frame, or putting it in the reconnect
  // URL -- both expose the token to code the panel runs or to a request line in a log, whereas
  // an HttpOnly cookie is never readable from JavaScript. Two plain fetches is the cheaper
  // trade, and they run exactly once per session.
  login: (username: string, password: string) =>
    http<LoginResult>('/api/auth/login', { method: 'POST', body: { username, password } }),
  logout: (all = false) =>
    http<{ ok: boolean }>('/api/auth/logout', { method: 'POST', body: { all } }),
  setAdminPassword: (current: string, password: string) =>
    call<{ ok: boolean; note: string; expires_at?: number }>('auth.password', { current, password }),

  // ---- extraction sources ----
  // logsHistory is the ring buffer's current contents. The live tail arrives as a
  // subscription; this is only what was already in the buffer when the page opened.
  logsHistory: () => call<Array<{ ts: string; level: string; msg: string; seq?: number }>>('logs.history'),

  sources: () => call<{ ok: boolean; sources: SourceView[] | null }>('sources'),
  saveSources: (sources: SourceView[]) =>
    call<{ ok: boolean; sources: SourceView[] | null; need_restart?: string[] }>('sources.save', { sources }),
  // deleteSource() used to live here. The server route stays (DELETE /api/sources?name=)
  // because it has its own semantics -- an empty name clears the whole list -- and API
  // clients use it. The panel does not: the editor submits the list as a whole, so wiring
  // this to the row's delete button would give that one button a different commit
  // semantics from every other edit on the page (gone immediately, even if you navigate
  // away without saving).
  testSource: (source: Partial<SourceView>, count = 1) =>
    call<SourceTestResult>('sources.test', { source, count }),
}
