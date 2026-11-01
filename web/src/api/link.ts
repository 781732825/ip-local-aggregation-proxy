// The console's transport.
//
// Every request the panel makes goes over one WebSocket instead of HTTP. Two reasons, and
// both are about what the panel actually is:
//
//   1. It is a live dashboard. It was polling /api/overview every 2.5s from every open tab,
//      rebuilding a full pool snapshot each time, and running a second transport (SSE) for
//      the log page with its own reconnect logic. One socket replaces both, and the server
//      can push the moment something changes instead of waiting for the next tick.
//   2. Every mutation was a request + a follow-up re-fetch to learn what the server stored.
//      Over one connection the reply carries the result, so "saved" and "here is what is now
//      in force" are the same round trip.
//
// Protocol (see internal/admin/ws.go):
//
//   client -> server  {id, method, params}
//   server -> client  {id, result} | {id, error}
//   server -> client  {type:"event", topic, data}
//
// The transport is chosen from the page's own protocol, so an https:// deployment uses wss://
// without any configuration: ws under TLS would be blocked as mixed content, and that failure
// is silent in most browsers (the socket just never opens).

import { ref } from 'vue'

export type Listener = (data: any) => void

// Connection states the UI renders. Named rather than booleans because "reconnecting" and
// "offline" want different wording, and a caller checking `connected` alone cannot tell them
// apart.
export type LinkState = 'connecting' | 'open' | 'reconnecting' | 'closed'

interface Pending {
  resolve: (v: any) => void
  reject: (e: Error) => void
  timer: number
}

const RPC_TIMEOUT_MS = 20_000
const MAX_BACKOFF_MS = 10_000
// A call made while the socket is down waits at most this long for it to come back. Shorter
// than the RPC timeout, because when the server is unreachable the useful answer is "not
// connected", not "timed out".
const READY_TIMEOUT_MS = 5_000

export class WsLink {
  // state is reactive so the shell can render a banner without polling.
  readonly state = ref<LinkState>('connecting')
  // lastError is shown verbatim: a rejected handshake and a dropped socket need different
  // responses from the operator (one is a login problem, the other a network one).
  readonly lastError = ref<string>('')

  private sock: WebSocket | null = null
  private nextId = 1
  private pending = new Map<number, Pending>()
  private listeners = new Map<string, Set<Listener>>()
  private retry = 0
  private retryTimer: number | undefined
  private stopped = false
  // waiters are calls parked until the socket opens.
  //
  // A single slot would be enough for a shell that loads one page at a time, and wrong the
  // moment two do: the second caller would overwrite the first's resolver, which then never
  // fires and hangs until its own timeout. They wait in a list for the same reason they wait
  // at all -- a call issued during a reconnect must be delivered, not dropped.
  private waiters: Array<() => void> = []

  // urlFor derives the socket URL from the page's own location.
  //
  // Derived, not configured: the panel is served by the same process that answers the
  // socket, so window.location is the only correct source. An explicit setting would be a
  // second place to get it wrong, and the common failure -- an https page opening a ws://
  // socket -- is blocked as mixed content with no useful error in the console.
  static urlFor(): string {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    return `${proto}//${window.location.host}/api/ws`
  }

  // connect opens the socket and keeps it open until close() is called.
  connect(): void {
    this.stopped = false
    this.open()
  }

  private open(): void {
    if (this.stopped) return
    if (this.sock && (this.sock.readyState === WebSocket.OPEN || this.sock.readyState === WebSocket.CONNECTING)) {
      return
    }
    this.state.value = this.retry === 0 ? 'connecting' : 'reconnecting'
    let sock: WebSocket
    try {
      sock = new WebSocket(WsLink.urlFor())
    } catch (e: any) {
      // A malformed URL throws synchronously. Treat it like any other failure so the panel
      // shows a message instead of an unhandled rejection.
      this.lastError.value = e?.message ?? String(e)
      this.scheduleRetry()
      return
    }
    this.sock = sock

    sock.onopen = () => {
      this.retry = 0
      this.state.value = 'open'
      this.lastError.value = ''
      // Re-subscribe on every (re)connect: the server keeps subscriptions per session, so a
      // new socket starts with none.
      for (const topic of this.listeners.keys()) {
        this.call('subscribe', { topics: [topic] }).catch(() => {
          /* the next open retries; nothing useful to say here */
        })
      }
      // Release everything parked during the handshake or a reconnect.
      const waiting = this.waiters
      this.waiters = []
      for (const w of waiting) w()
    }

    sock.onmessage = (ev) => {
      if (typeof ev.data !== 'string') {
        // Binary frames are never part of this protocol; ignoring one is safer than
        // attempting to parse it.
        return
      }
      let msg: any
      try {
        msg = JSON.parse(ev.data)
      } catch {
        return
      }
      if (msg && msg.type === 'event') {
        this.emit(msg.topic, msg.data)
        return
      }
      if (typeof msg?.id === 'number') {
        const p = this.pending.get(msg.id)
        if (!p) return
        this.pending.delete(msg.id)
        window.clearTimeout(p.timer)
        if (msg.error) p.reject(new WsError(msg.error))
        else p.resolve(msg.result)
      }
    }

    // No `ev` inspection: a browser gives the HTTP status of a failed upgrade nowhere
    // except the console, so the useful information is the socket's own lifecycle. The
    // panel's banner says "重连中" and the server's log has the reason.
    sock.onclose = () => {
      if (this.sock === sock) this.sock = null
      this.failPending(new WsError('连接已断开'))
      if (this.stopped) {
        this.state.value = 'closed'
        return
      }
      this.state.value = 'reconnecting'
      this.scheduleRetry()
    }

    sock.onerror = () => {
      // onclose always follows; retrying here would double the backoff.
    }
  }

  private scheduleRetry(): void {
    if (this.stopped || this.retryTimer !== undefined) return
    // Exponential backoff with a cap. A panel left open overnight against a stopped backend
    // would otherwise open a socket every few milliseconds.
    const delay = Math.min(MAX_BACKOFF_MS, 250 * 2 ** this.retry)
    this.retry = Math.min(this.retry + 1, 8)
    this.retryTimer = window.setTimeout(() => {
      this.retryTimer = undefined
      this.open()
    }, delay)
  }

  private failPending(err: Error): void {
    for (const [, p] of this.pending) {
      window.clearTimeout(p.timer)
      p.reject(err)
    }
    this.pending.clear()
  }

  // call sends one RPC and resolves with its result.
  //
  // It waits for an open socket rather than failing: a save attempted during a reconnect
  // must not be silently lost, and the wait is bounded by the socket's own reconnect delay.
  async call<T = any>(method: string, params?: any): Promise<T> {
    await this.ready()
    const sock = this.sock
    if (!sock || sock.readyState !== WebSocket.OPEN) {
      throw new WsError('连接不可用')
    }
    const id = this.nextId++
    return new Promise<T>((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(id)
        reject(new WsError(`请求超时（${method}）`))
      }, RPC_TIMEOUT_MS)
      this.pending.set(id, { resolve, reject, timer })
      try {
        sock.send(JSON.stringify({ id, method, params }))
      } catch (e: any) {
        this.pending.delete(id)
        window.clearTimeout(timer)
        reject(new WsError(e?.message ?? String(e)))
      }
    })
  }

  // ready resolves when the socket is open, or rejects if the link is stopped.
  //
  // Bounded: a server that is down for an hour would otherwise leave every caller hanging on
  // its own 20s timeout while the reconnect loop backs off past it. Failing here with the
  // socket's own error says what is actually wrong, and the caller can retry.
  private ready(): Promise<void> {
    if (this.sock?.readyState === WebSocket.OPEN) return Promise.resolve()
    if (this.stopped) return Promise.reject(new WsError('连接已关闭'))
    return new Promise<void>((resolve, reject) => {
      const waiter = () => {
        window.clearTimeout(timer)
        resolve()
      }
      const timer = window.setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== waiter)
        reject(new WsError(this.lastError.value || '无法连接到服务器'))
      }, READY_TIMEOUT_MS)
      this.waiters.push(waiter)
    })
  }

  // subscribe registers a listener for one topic and asks the server for it.
  //
  // Returns an unsubscribe function. Re-subscribing to a topic already registered is
  // idempotent, so a component that mounts twice does not double its traffic.
  subscribe(topic: string, fn: Listener): () => void {
    let set = this.listeners.get(topic)
    if (!set) {
      set = new Set()
      this.listeners.set(topic, set)
      // Only the first listener for a topic needs to tell the server.
      if (this.sock?.readyState === WebSocket.OPEN) {
        this.call('subscribe', { topics: [topic] }).catch(() => {})
      }
    }
    set.add(fn)
    return () => {
      const cur = this.listeners.get(topic)
      if (!cur) return
      cur.delete(fn)
      if (cur.size === 0) {
        this.listeners.delete(topic)
        // The server keeps pushing until told to stop; leaving the topic subscribed would
        // keep the whole overview snapshot flowing for a page nobody is looking at.
        if (this.listeners.size === 0) {
          this.call('unsubscribe').catch(() => {})
        }
      }
    }
  }

  private emit(topic: string, data: any): void {
    const set = this.listeners.get(topic)
    if (!set) return
    for (const fn of set) {
      try {
        fn(data)
      } catch {
        // A listener that throws must not take the socket down; the next event will
        // still be delivered to the others.
      }
    }
  }

  close(): void {
    this.stopped = true
    // Parked calls must be released, not left to time out: close() is called on unmount, and
    // an unresolved promise there keeps the store alive.
    const waiting = this.waiters
    this.waiters = []
    for (const w of waiting) w()
    if (this.retryTimer !== undefined) {
      window.clearTimeout(this.retryTimer)
      this.retryTimer = undefined
    }
    this.sock?.close()
    this.sock = null
    this.state.value = 'closed'
  }
}

// WsError carries the server's own message, which is the whole point: the settings endpoint
// returns per-field validation text, and replacing it with "request failed" hides exactly
// what the operator needs to fix.
export class WsError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'WsError'
  }
}

// link is the process-wide connection. One socket per tab: the browser multiplexes nothing,
// and a second connection would double every push.
export const link = new WsLink()
