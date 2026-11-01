import { computed, ref, watchEffect } from 'vue'

// Theme and density are a client-side preference, not a server setting: they are
// about this browser on this screen, and storing them server-side would make two
// people sharing one panel fight over them.
export type ThemeName = 'light-blue' | 'dark-navy' | 'slate' | 'dark-slate' | 'system'
export type Density = 'comfortable' | 'compact'

const THEME_KEY = 'ipproxy.theme'
const DENSITY_KEY = 'ipproxy.density'
const ACCENT_KEY = 'ipproxy.accent'

export const THEMES: Array<{ value: ThemeName; label: string }> = [
  { value: 'light-blue', label: '蓝白（浅）' },
  { value: 'dark-navy', label: '深蓝（深）' },
  { value: 'slate', label: '青灰（浅）' },
  { value: 'dark-slate', label: '石墨（深）' },
  { value: 'system', label: '跟随系统' },
]

// Accent presets. The hex values are the ones a person can name; the arbitrary
// input accepts anything else.
export const ACCENTS: Array<{ value: string; label: string }> = [
  { value: '', label: '主题默认' },
  { value: '#2563eb', label: '蓝' },
  { value: '#0ea5e9', label: '青' },
  { value: '#4f46e5', label: '靛' },
  { value: '#7c3aed', label: '紫' },
  { value: '#16a34a', label: '绿' },
  { value: '#d97706', label: '琥珀' },
]

function readStored<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const v = localStorage.getItem(key)
    if (v && (allowed as readonly string[]).includes(v)) return v as T
  } catch {
    // Private mode / disabled storage. A console that refuses to render because a
    // preference could not be read is worse than one that forgets the preference.
  }
  return fallback
}

const theme = ref<ThemeName>(
  readStored(THEME_KEY, THEMES.map((t) => t.value), 'light-blue'),
)
const density = ref<Density>(readStored(DENSITY_KEY, ['comfortable', 'compact'] as const, 'comfortable'))
const accent = ref<string>(readStored(ACCENT_KEY, [''], '') || readLocal(ACCENT_KEY))

function readLocal(key: string): string {
  try {
    return localStorage.getItem(key) ?? ''
  } catch {
    return ''
  }
}

// Resolving 'system' to something concrete is only needed for the Naive UI theme
// override: the CSS side resolves through a media query on its own.
const prefersDark = ref(
  typeof window !== 'undefined' && window.matchMedia
    ? window.matchMedia('(prefers-color-scheme: dark)').matches
    : false,
)

if (typeof window !== 'undefined' && window.matchMedia) {
  const mq = window.matchMedia('(prefers-color-scheme: dark)')
  const onChange = (e: MediaQueryListEvent) => {
    prefersDark.value = e.matches
  }
  if (mq.addEventListener) mq.addEventListener('change', onChange)
  else mq.addListener(onChange) // Safari < 14
}

const effectiveTheme = computed<Exclude<ThemeName, 'system'>>(() => {
  if (theme.value === 'system') return prefersDark.value ? 'dark-navy' : 'light-blue'
  return theme.value
})

const isDark = computed(
  () => effectiveTheme.value === 'dark-navy' || effectiveTheme.value === 'dark-slate',
)

function persist() {
  try {
    localStorage.setItem(THEME_KEY, theme.value)
    localStorage.setItem(DENSITY_KEY, density.value)
    localStorage.setItem(ACCENT_KEY, accent.value)
  } catch {
    // Preference not saved; the UI still works for this session.
  }
}

// One effect applies everything to <html>. Keeping it here rather than in a
// component means the attributes are already correct on first paint, before any
// view mounts -- otherwise the console flashes the default theme.
watchEffect(() => {
  const root = document.documentElement
  root.setAttribute('data-theme', theme.value)
  root.setAttribute('data-density', density.value)
  if (accent.value) {
    root.style.setProperty('--primary', accent.value)
    // The soft variant is only ever a background wash, so a fixed low alpha of the
    // accent is both correct across themes and cheaper than a colour-math helper.
    root.style.setProperty('--primary-soft', hexToSoft(accent.value, isDark.value))
  } else {
    root.style.removeProperty('--primary')
    root.style.removeProperty('--primary-soft')
  }
  persist()
})

function hexToSoft(hex: string, dark: boolean): string {
  const m = /^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(hex.trim())
  if (!m) return dark ? '#16233c' : '#eff4ff'
  const r = parseInt(m[1], 16)
  const g = parseInt(m[2], 16)
  const b = parseInt(m[3], 16)
  const a = dark ? 0.18 : 0.1
  return `rgba(${r}, ${g}, ${b}, ${a})`
}

export function useTheme() {
  return { theme, density, accent, effectiveTheme, isDark, THEMES, ACCENTS }
}
