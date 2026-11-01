<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch, shallowRef } from 'vue'
import * as echarts from 'echarts'
import { useTheme } from '@/theme'

// Thin ECharts wrapper.
//
// Two details matter more than the wrapper itself: the chart is re-created when the
// theme changes (ECharts bakes colours in at setOption time and does not read CSS
// variables), and it is resized with a ResizeObserver because a chart inside a tab or
// a grid is 0x0 on first paint.
const props = defineProps<{
  option: echarts.EChartsCoreOption
  height?: string
}>()

const el = ref<HTMLDivElement | null>(null)
const chart = shallowRef<echarts.ECharts | null>(null)
const { isDark } = useTheme()
let ro: ResizeObserver | null = null

// buildOption injects the theme's colour into whatever the caller passed, so a view
// never has to know which palette is active.
function themedOption(): echarts.EChartsCoreOption {
  const css = getComputedStyle(document.documentElement)
  const text = css.getPropertyValue('--muted').trim() || '#64748b'
  const border = css.getPropertyValue('--border').trim() || '#e3e9f2'
  const primary = css.getPropertyValue('--primary').trim() || '#2563eb'
  const ok = css.getPropertyValue('--ok').trim() || '#15803d'
  const danger = css.getPropertyValue('--danger').trim() || '#b91c1c'

  const opt: any = { backgroundColor: 'transparent', ...props.option }

  // Axis and legend styling is uniform across every chart in the console, so it is
  // applied here instead of repeated (and eventually inconsistent) in each view.
  const axes = (v: any) => {
    if (!v) return
    const list = Array.isArray(v) ? v : [v]
    for (const a of list) {
      if (a.axisLabel) a.axisLabel.color = text
      if (a.nameTextStyle) a.nameTextStyle.color = text
      if (a.axisLine) a.axisLine.lineStyle = { ...(a.axisLine.lineStyle ?? {}), color: border }
      if (a.splitLine) a.splitLine.lineStyle = { ...(a.splitLine.lineStyle ?? {}), color: border }
    }
  }
  axes(opt.xAxis)
  axes(opt.yAxis)

  if (opt.legend) {
    const items = Array.isArray(opt.legend) ? opt.legend : [opt.legend]
    for (const l of items) {
      l.textStyle = { ...(l.textStyle ?? {}), color: text }
    }
  }

  opt.color = opt.color ?? [primary, ok, danger, '#7c3aed', '#0ea5e9']
  return opt
}

function render() {
  if (!chart.value) return
  chart.value.setOption(themedOption(), { notMerge: true })
}

function mount() {
  if (!el.value) return
  chart.value = echarts.init(el.value, undefined, { renderer: 'canvas' })
  render()
}

function unmount() {
  ro?.disconnect()
  ro = null
  chart.value?.dispose()
  chart.value = null
}

onMounted(() => {
  mount()
  if (el.value) {
    ro = new ResizeObserver(() => chart.value?.resize())
    ro.observe(el.value)
  }
})

onUnmounted(unmount)

// A theme switch changes the CSS variables, so the chart has to be told.
watch(
  () => isDark.value,
  () => {
    unmount()
    mount()
  },
)

watch(() => props.option, render, { deep: true })
</script>

<template>
  <div ref="el" :style="{ width: '100%', height: height || '260px' }" />
</template>
