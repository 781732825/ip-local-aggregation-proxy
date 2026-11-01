<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { NSpin, useMessage } from 'naive-ui'
import { api, ApiError, type SourceView, type SourceTestResult } from '@/api/client'

// Extraction sources, edited as a whole list.
//
// Form-based rather than a JSON textarea: the common failure is a wrong URL or a
// provider that answers with an error page, and neither is easier to see in JSON.
// The "test" button exists because "saved successfully" says nothing about whether
// extraction actually works.

const message = useMessage()

const loading = ref(true)
const saving = ref(false)
const dirty = ref(false)
const rows = ref<SourceView[]>([])


function blank(): SourceView {
  return {
    name: '',
    type: 'generic',
    enabled: true,
    scheme: 'http',
    url: '',
    headers: {},
    timeout_secs: null,
    ttl_secs: null,
    parse: { kind: 'lines', regex: '', error_patterns: [], json: null },
  }
}

function normalise(s: SourceView): SourceView {
  // A form edit must not be blocked by a null field the server would default
  // anyway; the server fills scheme/type/parse.kind if they arrive empty, so the
  // UI just has to render them.
  return {
    ...s,
    enabled: s.enabled ?? true,
    headers: s.headers ?? {},
    parse: {
      kind: s.parse?.kind || 'lines',
      regex: s.parse?.regex ?? '',
      error_patterns: s.parse?.error_patterns ?? [],
      json: s.parse?.json ?? null,
    },
  }
}

async function load() {
  loading.value = true
  try {
    const res = await api.sources()
    rows.value = (res.sources ?? []).map(normalise)
    dirty.value = false
  } catch (e) {
    message.error(e instanceof ApiError ? e.message : String(e))
  } finally {
    loading.value = false
  }
}

function add() {
  rows.value.push(blank())
  dirty.value = true
}

// remove deletes the row locally; the whole list is submitted on save.
//
// api.deleteSource exists and the server implements DELETE /api/sources?name= with its own
// branch for "clear everything", but nothing called it: the editor replaces the list as a
// whole. Wiring it here as an immediate delete would give this one button a different
// commit semantics from every other edit on the page -- press it, and the source is gone
// even if the operator then navigates away without saving. The row-button stays local.
function remove(i: number) {
  rows.value.splice(i, 1)
  dirty.value = true
}

// errorPatternText is a single editable string; the server stores a list. Editing a
// list with add/remove buttons per character is unusable, and these are usually one
// or two prefixes. Comma-separated, because a provider's error text routinely
// contains spaces and full stops (DB1., 请先添加白名单) that would split a
// space-separated field in the wrong place.
function errorPatternText(s: SourceView): string {
  return s.parse.error_patterns.join(', ')
}

function setErrorPatternText(s: SourceView, text: string) {
  s.parse.error_patterns = text
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
  dirty.value = true
}

// setParseKind materialises parse.json when the operator picks the json mode.
//
// The four key-name inputs bind to s.parse.json.<field>, and parse.json is null until the
// server (or this function) creates it. Selecting json therefore rendered a null
// dereference: the browser threw on s.parse.json.list, so the inputs never appeared and the
// only thing on screen was the warning "选择 json 后请填写至少一个键名" -- an instruction the
// form gave no way to follow.
function setParseKind(s: SourceView, kind: string) {
  s.parse.kind = kind
  if (kind === 'json' && !s.parse.json) {
    s.parse.json = { list: '', ip: '', port: '', addr: '' }
  }
  dirty.value = true
}

// jsonSelectorFilled reports whether at least one key name is set.
//
// The warning used to test "!s.parse.json", which setParseKind now always creates -- so it
// would never appear again. What actually makes the parser fail is an empty selector, not
// a missing object.
function jsonSelectorFilled(s: SourceView): boolean {
  const j = s.parse.json
  if (!j) return false
  return Boolean((j.list || '').trim() || (j.ip || '').trim() || (j.port || '').trim() || (j.addr || '').trim())
}

function headerText(s: SourceView): string {
  return Object.entries(s.headers ?? {})
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n')
}

function setHeaderText(s: SourceView, text: string) {
  const out: Record<string, string> = {}
  for (const line of text.split('\n')) {
    const idx = line.indexOf(':')
    if (idx <= 0) continue
    const k = line.slice(0, idx).trim()
    const v = line.slice(idx + 1).trim()
    if (k) out[k] = v
  }
  s.headers = out
  dirty.value = true
}

async function save() {
  saving.value = true
  try {
    // Blank rows are dropped rather than rejected: the form starts a new source the
    // moment "+ 添加" is clicked, and an operator who changes their mind should not
    // have to find the delete button.
    const payload = rows.value.filter((r) => r.name.trim() || r.url.trim())
    const res = await api.saveSources(payload)
    rows.value = (res.sources ?? []).map(normalise)
    dirty.value = false
    // "已生效" must be earned. If source.Compile failed, the settings row is saved but
    // the pool keeps the old sources, and a hardcoded success message hides exactly that.
    const nr = res.need_restart ?? []
    if (nr.length) {
      message.warning(`提取源已保存，但未全部生效：${nr.join('、')}`)
    } else {
      message.success('提取源已保存并生效')
    }
  } catch (e) {
    message.error(e instanceof ApiError ? e.message : String(e))
  } finally {
    saving.value = false
  }
}

// ---- per-row test ---- //

const testing = ref<number | null>(null)
const results = ref<Record<number, SourceTestResult>>({})

async function test(i: number) {
  testing.value = i
  try {
    const res = await api.testSource(rows.value[i], 1)
    results.value[i] = res
    if (res.ok) message.success(`提取成功，${res.count} 个地址`)
    else message.warning('提取失败，详见卡片下方的原始响应')
  } catch (e) {
    results.value[i] = {
      ok: false,
      elapsed_ms: 0,
      count: 0,
      note: '',
      sample: [],
      error: e instanceof ApiError ? e.message : String(e),
    }
  } finally {
    testing.value = null
  }
}

const enabledCount = computed(() => rows.value.filter((r) => r.enabled !== false).length)

onMounted(load)

defineExpose({ reload: load })
</script>

<template>
  <div>
    <div v-if="loading" class="py-6 text-center"><NSpin size="small" /></div>

    <div v-else class="space-y-2.5">
      <div
        v-for="(s, i) in rows"
        :key="i"
        class="rounded-lg border border-border bg-panel-2 p-3"
      >
        <div class="grid gap-2 md:grid-cols-12">
          <div class="md:col-span-4">
            <label class="mb-1 block text-[11px] text-muted">名称</label>
            <input v-model="s.name" class="input mono text-xs" placeholder="xiequ-http" @input="dirty = true" />
          </div>
          <div class="md:col-span-2">
            <label class="mb-1 block text-[11px] text-muted">协议</label>
            <select v-model="s.scheme" class="input text-xs" @change="dirty = true">
              <option value="http">http</option>
              <option value="socks5">socks5</option>
            </select>
          </div>
          <div class="md:col-span-2">
            <label class="mb-1 block text-[11px] text-muted">解析</label>
            <select
              :value="s.parse.kind"
              class="input text-xs"
              @change="setParseKind(s, ($event.target as HTMLSelectElement).value)"
            >
              <option value="lines">lines（每行一个）</option>
              <option value="regex">regex</option>
              <option value="json">json</option>
            </select>
          </div>
          <div class="flex items-end md:col-span-2">
            <label class="flex items-center gap-2 pb-1.5 text-xs text-muted">
              <input v-model="s.enabled" type="checkbox" @change="dirty = true" />
              启用
            </label>
          </div>
          <div class="flex items-end justify-end gap-1.5 md:col-span-2">
            <button class="btn text-xs" :disabled="testing === i" @click="test(i)">
              {{ testing === i ? '测试中…' : '测试提取' }}
            </button>
            <button class="btn text-xs" @click="remove(i)">删除</button>
          </div>
        </div>

        <div class="mt-2">
          <label class="mb-1 block text-[11px] text-muted">
            URL（用 <code class="mono">{num}</code> 表示每次提取的编号）
          </label>
          <input
            v-model="s.url"
            class="input mono text-xs"
            placeholder="http://api.example.com/get?num={num}&type=text"
            @input="dirty = true"
          />
        </div>

        <div v-if="s.parse.kind === 'regex'" class="mt-2">
          <label class="mb-1 block text-[11px] text-muted">正则（需含两个捕获组：IP、端口）</label>
          <input
            v-model="s.parse.regex"
            class="input mono text-xs"
            placeholder="(\d+\.\d+\.\d+\.\d+):(\d+)"
            @input="dirty = true"
          />
        </div>

        <div v-if="s.parse.kind === 'json'" class="mt-2 grid gap-2 md:grid-cols-4">
          <div>
            <label class="mb-1 block text-[11px] text-muted">list 路径</label>
            <input v-model="s.parse.json!.list" class="input mono text-xs" placeholder="data.list" @input="dirty = true" />
          </div>
          <div>
            <label class="mb-1 block text-[11px] text-muted">ip 键</label>
            <input v-model="s.parse.json!.ip" class="input mono text-xs" placeholder="ip" @input="dirty = true" />
          </div>
          <div>
            <label class="mb-1 block text-[11px] text-muted">port 键</label>
            <input v-model="s.parse.json!.port" class="input mono text-xs" placeholder="port" @input="dirty = true" />
          </div>
          <div>
            <label class="mb-1 block text-[11px] text-muted">addr 键（含 ip:port 时）</label>
            <input v-model="s.parse.json!.addr" class="input mono text-xs" placeholder="addr" @input="dirty = true" />
          </div>
        </div>
        <p
          v-if="s.parse.kind === 'json' && !jsonSelectorFilled(s)"
          class="mt-1 text-[11px] text-warn"
        >
          填数组所在的路径，如 data.list。留空意味着整个响应就是数组，
          只有接口直接返回数组时才成立。
        </p>

        <div class="mt-2 grid gap-2 md:grid-cols-2">
          <div>
            <label class="mb-1 block text-[11px] text-muted">
              错误前缀（逗号分隔，命中即判定提取失败）
            </label>
            <input
              :value="errorPatternText(s)"
              class="input mono text-xs"
              placeholder="DB1., 请先添加白名单, 余额不足"
              @input="setErrorPatternText(s, ($event.target as HTMLInputElement).value)"
            />
          </div>
          <div>
            <label class="mb-1 block text-[11px] text-muted">
              请求头（每行 <code class="mono">Key: Value</code>，可选）
            </label>
            <textarea
              :value="headerText(s)"
              class="input mono text-xs"
              rows="2"
              placeholder="Authorization: Bearer xxx"
              @input="setHeaderText(s, ($event.target as HTMLTextAreaElement).value)"
            />
          </div>
        </div>

        <!-- Test output, inline under the row it belongs to. -->
        <div v-if="results[i]" class="mt-2.5 rounded border border-border bg-panel p-2.5 text-xs">
          <div class="flex flex-wrap items-baseline gap-2">
            <span :class="results[i].ok ? 'text-ok' : 'text-danger'" class="font-semibold">
              {{ results[i].ok ? '提取成功' : '提取失败' }}
            </span>
            <span class="text-muted">{{ results[i].elapsed_ms }} ms</span>
            <span v-if="results[i].ok" class="text-muted">共 {{ results[i].count }} 个地址</span>
          </div>

          <div v-if="results[i].ok && results[i].sample.length" class="mt-1.5 space-y-0.5">
            <div v-for="p in results[i].sample" :key="p.key" class="mono text-muted">
              {{ p.scheme }}://{{ p.addr }}
            </div>
          </div>

          <!-- The provider's own words. This is the whole point of the test:
               "DB1.请先添加白名单" tells the operator what to do; a generic
               "提取失败" does not. -->
          <div v-if="!results[i].ok" class="mt-1.5 space-y-1">
            <div v-if="results[i].error" class="text-danger">{{ results[i].error }}</div>
            <div v-if="results[i].raw" class="rounded bg-panel-2 p-2 mono text-[11px] text-muted">
              原始响应：{{ results[i].raw }}
            </div>
            <div v-if="results[i].hint" class="text-warn">{{ results[i].hint }}</div>
          </div>

          <div class="mt-1.5 text-[11px] text-muted">{{ results[i].note }}</div>
        </div>
      </div>

      <p v-if="!rows.length" class="rounded-lg bg-panel-2 p-3 text-xs text-muted">
        还没有提取源。动态池靠它拿短效 IP；只用固定池可以不配置。
      </p>

      <div class="flex flex-wrap items-center gap-2">
        <button class="btn text-xs" @click="add">+ 添加提取源</button>
        <div class="flex-1" />
        <span v-if="dirty" class="text-xs text-warn">有未保存的改动</span>
        <span v-else class="text-xs text-muted">{{ enabledCount }} 个启用</span>
        <button class="btn btn-primary text-xs" :disabled="saving || !dirty" @click="save">
          {{ saving ? '保存中…' : '保存提取源' }}
        </button>
      </div>
    </div>
  </div>
</template>
