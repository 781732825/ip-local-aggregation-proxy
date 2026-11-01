import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { api, type Overview, type DriverStatus, type Generation } from '@/api/client'
import { link } from '@/api/link'

// Shared live state.
//
// This store used to own a 2.5s polling loop. It now owns subscriptions: the server pushes
// a snapshot on its own schedule, and every page reads the same refs. Two consequences worth
// knowing about:
//
//   - polling is gone. There is no interval to tune and no request storm when several tabs
//     are open, because the push is per connection and the snapshot is built once per tick
//     on the server rather than once per tab per tick.
//   - `stale` is still here, because "connected" is not the same as "receiving". A socket
//     can be open while the server is wedged, and a dashboard that silently stops updating is
//     the failure mode this flag exists to surface.
export const useLiveStore = defineStore('live', () => {
  const overview = ref<Overview | null>(null)
  const driver = ref<DriverStatus | null>(null)
  const generation = ref<Generation | null>(null)
  const lastError = ref<string>('')
  const lastOkAt = ref<number>(0)

  // staleAt is a clock the template can depend on.
  //
  // A computed that reads Date.now() computes once and then keeps that answer: Date.now() is
  // not a reactive dependency, so the value never recomputes on its own and "the data is
  // stale" would stay false forever. A ticking ref makes the passage of time observable.
  const clock = ref(Date.now())
  // Owned by the store's lifetime, not by a mount: stop()/start() happen on every navigation
  // between the shell and the login page, and a timer created once in setup and cleared in
  // stop() would leave the clock frozen after the first return.
  let clockTimer: number | undefined
  function startClock() {
    if (clockTimer !== undefined) return
    clock.value = Date.now()
    clockTimer = window.setInterval(() => {
      clock.value = Date.now()
    }, 1000)
  }
  function stopClock() {
    if (clockTimer === undefined) return
    window.clearInterval(clockTimer)
    clockTimer = undefined
  }

  const stale = computed(() => {
    // A connection that has never delivered a snapshot is not "stale", it is "starting" --
    // saying otherwise puts a warning banner on screen during a normal first load.
    if (!lastOkAt.value) return false
    return clock.value - lastOkAt.value > 10_000
  })

  // linkState mirrors the socket so the shell can render "reconnecting" without importing
  // the transport directly.
  const linkState = computed(() => link.state.value)

  let offPool: (() => void) | null = null
  let offDriver: (() => void) | null = null
  let started = false

  function applyOverview(data: any) {
    if (!data) return
    overview.value = data as Overview
    // The pushed payload carries generation and driver too, so a single event keeps all
    // three in step. Reading them from their own topics would let the page render a driver
    // state from one second and a pool state from another.
    if (data.generation) generation.value = data.generation
    if (data.driver) driver.value = data.driver
    lastError.value = ''
    lastOkAt.value = Date.now()
  }

  function start() {
    if (started) return
    started = true
    startClock()
    // Subscribe before the first push arrives, so the page does not have to wait a full
    // second to render. The one-shot read is also what populates the store while the socket
    // is still handshaking.
    offPool = link.subscribe('pool', applyOverview)
    offDriver = link.subscribe('driver', (data: any) => {
      if (data) driver.value = data as DriverStatus
    })
    void api
      .overview()
      .then(applyOverview)
      .catch((e: any) => {
        lastError.value = e?.message ?? String(e)
      })
  }

  function stop() {
    offPool?.()
    offDriver?.()
    offPool = null
    offDriver = null
    started = false
    stopClock()
  }

  // refreshNow asks the server for a fresh snapshot immediately.
  //
  // Kept because a mutation wants its result reflected at once; waiting for the next tick
  // would make a save look like it did nothing for up to a second.
  async function refreshNow() {
    try {
      applyOverview(await api.overview())
    } catch (e: any) {
      lastError.value = e?.message ?? String(e)
    }
  }

  return { overview, driver, generation, lastError, lastOkAt, stale, linkState, start, stop, refreshNow }
})
