<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { NButton, NInput, useMessage } from 'naive-ui'
import { api, ApiError } from '@/api/client'

// The login view is deliberately standalone: no sidebar, no subscriptions, no dependency on
// a session. It must render when everything else is refused.
//
// Login and logout are the only two calls in the panel that still use HTTP, and the reason is
// a protocol constraint rather than an omission. Establishing a session means sending
// `Set-Cookie: ipproxy_session=...`, which is an HTTP *response header*; a WebSocket upgrade
// replies 101 and then owns the socket, so there is no point at which a header could be added
// to a response the browser is still reading. The alternatives -- returning the token in the
// frame and having the client present it on every later call, or carrying it in the reconnect
// URL -- both put a bearer token somewhere it can be read (an RPC payload the panel handles,
// or a request line in a log). Keeping the cookie HttpOnly and letting the browser carry it is
// strictly safer, so those two calls stay on HTTP and everything else uses the socket.
const route = useRoute()
const router = useRouter()
const message = useMessage()

const username = ref('admin')
const password = ref('')
const busy = ref(false)
const error = ref('')
const loaded = ref(false)

// The panel's address and password state decide whether a login is even needed.
// Showing a password prompt to a single-user loopback install that has no password
// would be a wall with no key.
onMounted(async () => {
  try {
    const st = await api.authState()
    if (!st.required) {
      router.replace(nextPath())
      return
    }
    if (st.authenticated) {
      router.replace(nextPath())
      return
    }
    if (st.user) username.value = st.user
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : String(e)
  } finally {
    loaded.value = true
  }
})

function nextPath(): string {
  const raw = route.query.next
  const v = Array.isArray(raw) ? raw[0] : raw
  // Only allow a same-origin path: an attacker-supplied absolute URL here would
  // make the login form an open redirect.
  if (typeof v === 'string' && v.startsWith('/') && !v.startsWith('//')) return v
  return '/'
}

async function submit() {
  if (busy.value) return
  error.value = ''
  if (!password.value) {
    error.value = '请输入密码'
    return
  }
  busy.value = true
  try {
    await api.login(username.value.trim() || 'admin', password.value)
    message.success('已登录')
    router.replace(nextPath())
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : String(e)
    // Keep the typed username, clear only the secret: retyping both after a typo is
    // needless friction.
    password.value = ''
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="flex min-h-screen items-center justify-center bg-bg px-4">
    <div class="card w-full max-w-sm">
      <div class="mb-5 flex items-center gap-2.5">
        <div
          class="flex h-9 w-9 items-center justify-center rounded-lg text-xs font-bold"
          :style="{ background: 'var(--primary)', color: 'var(--primary-fg)' }"
        >
          IP
        </div>
        <div>
          <div class="text-base font-semibold leading-tight text-text">IPProxy 控制台</div>
          <div class="text-xs leading-tight text-muted">需要登录</div>
        </div>
      </div>

      <form class="space-y-3" @submit.prevent="submit">
        <div>
          <label class="mb-1 block text-xs text-muted">用户名</label>
          <NInput v-model:value="username" :disabled="busy || !loaded" placeholder="admin" />
        </div>
        <div>
          <label class="mb-1 block text-xs text-muted">密码</label>
          <NInput
            v-model:value="password"
            type="password"
            show-password-on="click"
            :disabled="busy"
            placeholder="面板密码"
            autocomplete="current-password"
            @keyup.enter="submit"
          />
        </div>

        <div v-if="error" class="rounded-lg bg-danger-soft px-3 py-2 text-xs text-danger">
          {{ error }}
        </div>

        <NButton type="primary" block :loading="busy" :disabled="!loaded" attr-type="submit">
          登录
        </NButton>
      </form>

      <p class="mt-4 text-[11px] leading-relaxed text-muted">
        忘记密码？在服务器上运行
        <code class="mono">ipproxy.exe --reset-admin-password</code>
        ，或用
        <code class="mono">--listen-admin 127.0.0.1:9000</code>
        只在回环监听并重新初始化。
      </p>
    </div>
  </div>
</template>
