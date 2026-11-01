import type { Config } from 'tailwindcss'

// Tailwind reads its colours from CSS variables rather than from literal values.
//
// This is the whole mechanism behind theming: one set of variables is defined per
// theme in style.css, and both Tailwind utilities (bg-panel, text-muted) and the
// Naive UI overrides derive from it. Hard-coding a palette here would mean the two
// component systems drift apart the first time a theme changes.
export default {
  content: ['./index.html', './src/**/*.{vue,ts}'],
  theme: {
    extend: {
      colors: {
        bg: 'var(--bg)',
        panel: 'var(--panel)',
        'panel-2': 'var(--panel-2)',
        border: 'var(--border)',
        text: 'var(--text)',
        muted: 'var(--muted)',
        primary: 'var(--primary)',
        'primary-soft': 'var(--primary-soft)',
        'primary-fg': 'var(--primary-fg)',
        ok: 'var(--ok)',
        'ok-soft': 'var(--ok-soft)',
        warn: 'var(--warn)',
        'warn-soft': 'var(--warn-soft)',
        danger: 'var(--danger)',
        'danger-soft': 'var(--danger-soft)',
      },
      fontFamily: {
        mono: ['Cascadia Code', 'JetBrains Mono', 'Consolas', 'monospace'],
      },
      borderRadius: {
        card: '10px',
      },
    },
  },
  plugins: [],
} satisfies Config
