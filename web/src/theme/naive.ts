import { computed } from 'vue'
import { darkTheme, type GlobalThemeOverrides } from 'naive-ui'
import { useTheme } from './index'

// Naive UI keeps the widgets that are genuinely hard to hand-roll -- virtual
// scrolling tables, date pickers, dialogs, dropdowns. Its colours still have to come
// from the same variables Tailwind uses, or the two systems visibly disagree at
// every seam (a card using tailwind's --panel next to a Naive table drawing its own
// background).
export function useNaiveTheme() {
  const { isDark, effectiveTheme } = useTheme()

  const theme = computed(() => (isDark.value ? darkTheme : null))

  function v(name: string, fallback: string): string {
    if (typeof window === 'undefined') return fallback
    const got = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
    return got || fallback
  }

  // Re-reading the CSS variables on every theme change is what keeps them in sync.
  // Reading them lazily inside a computed that depends on effectiveTheme makes the
  // recompute happen exactly when the variables change.
  const themeOverrides = computed<GlobalThemeOverrides>(() => {
    // Touch the dependency so this recomputes on a theme switch.
    void effectiveTheme.value
    const bg = v('--bg', '#f5f8fd')
    const panel = v('--panel', '#ffffff')
    const panel2 = v('--panel-2', '#f8fafd')
    const border = v('--border', '#e3e9f2')
    const text = v('--text', '#0f172a')
    const muted = v('--muted', '#64748b')
    const primary = v('--primary', '#2563eb')
    const primarySoft = v('--primary-soft', '#eff4ff')
    const primaryFg = v('--primary-fg', '#ffffff')
    const danger = v('--danger', '#b91c1c')
    const ok = v('--ok', '#15803d')
    const warn = v('--warn', '#b45309')

    return {
      common: {
        primaryColor: primary,
        primaryColorHover: primary,
        primaryColorPressed: primary,
        primaryColorSuppl: primary,
        errorColor: danger,
        successColor: ok,
        warningColor: warn,
        textColorBase: text,
        textColor1: text,
        textColor2: text,
        textColor3: muted,
        bodyColor: bg,
        cardColor: panel,
        modalColor: panel,
        popoverColor: panel,
        tableColor: panel,
        tableHeaderColor: panel2,
        tableColorHover: panel2,
        borderColor: border,
        dividerColor: border,
        inputColor: panel2,
        actionColor: panel2,
        borderRadius: '8px',
        fontSize: '13px',
        // The console is dense by design; Naive's defaults are aimed at forms.
        heightSmall: '28px',
        heightMedium: '32px',
        heightLarge: '38px',
      },
      Button: {
        textColorPrimary: primaryFg,
        borderRadiusMedium: '8px',
      },
      Card: {
        borderColor: border,
      },
      DataTable: {
        thColor: panel2,
        thTextColor: muted,
        tdColor: panel,
        tdColorHover: panel2,
        borderColor: border,
        thFontWeight: '600',
      },
      Input: {
        color: panel2,
        colorFocus: panel2,
        border: `1px solid ${border}`,
        borderFocus: `1px solid ${primary}`,
        boxShadowFocus: `0 0 0 3px ${primarySoft}`,
      },
      Tag: {
        borderRadius: '6px',
      },
      Popover: {
        color: panel,
        borderColor: border,
      },
    }
  })

  return { theme, themeOverrides }
}
