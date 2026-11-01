import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
// Loaded before any view so the theme attributes are applied on first paint and the
// console does not flash the default palette.
import './theme'
import './style.css'

import Overview from './views/Overview.vue'
import PoolView from './views/PoolView.vue'
import HijackView from './views/HijackView.vue'
import SettingsView from './views/SettingsView.vue'
import LogsView from './views/LogsView.vue'
import LoginView from './views/LoginView.vue'
import { onUnauthorized } from './api/client'

// Hash history keeps deep links working without any server-side rewrite, which
// matters because the console is served by go:embed from the same mux as /api.
const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/', name: 'overview', component: Overview, meta: { title: '概览' } },
    { path: '/pool', name: 'pool', component: PoolView, meta: { title: '代理池' } },
    { path: '/hijack', name: 'hijack', component: HijackView, meta: { title: '劫持' } },
    { path: '/settings', name: 'settings', component: SettingsView, meta: { title: '设置' } },
    { path: '/logs', name: 'logs', component: LogsView, meta: { title: '日志' } },
    // The login view is standalone: App.vue hides the shell for it so the sidebar
    // cannot sit next to a form the visitor has no access to.
    { path: '/login', name: 'login', component: LoginView, meta: { title: '登录', public: true } },
    // /driver from v2 bookmarks lands on the page that replaced it.
    { path: '/driver', redirect: '/hijack' },
    // Anything unrecognised is not a 404: the console is a single page, so land on
    // the overview rather than a blank route.
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

// One central reaction to an ended session. The guard is on the client because the
// server cannot know whether a stale tab is still open; the server's job is only to
// answer 401, and this turns that into a login form that comes back to where the
// operator was.
onUnauthorized(() => {
  const current = router.currentRoute.value
  if (current.name === 'login') return
  const next = current.fullPath
  router.replace({ name: 'login', query: next && next !== '/' ? { next } : {} })
})

createApp(App).use(createPinia()).use(router).mount('#app')
