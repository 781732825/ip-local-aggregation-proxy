#!/usr/bin/env node
// Guards the settings surface from the direction check-settings-form.mjs cannot see:
// a field the SERVER accepts and the PANEL has no input for anywhere.
//
// That script walks form -> fill -> buildPatch, which catches a declared-but-unwired
// field (silent overwrite of a stored value). It cannot catch the opposite shape: a field
// in settingsView, in the TypeScript interface, documented as hot-reloadable, with no
// control on any page. That is how pool.tunnel_first_byte, pool.tunnel_stall,
// pool.prefer_socks5_for_https and dial.fallback came to be editable only by opening the
// SQLite file by hand -- while the README told the operator they were live settings.
//
// The check reads the server's own JSON tags out of api.go, resolves the settingsView
// nesting, and requires every leaf to be bound (v-model) somewhere under web/src.
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const webSrc = join(here, '..', 'src')
const CR = String.fromCharCode(13)
const read = (p) => readFileSync(p, 'utf8').split(CR).join('')

const apiGo = read(join(here, '..', '..', 'internal', 'admin', 'api.go'))
const clientTs = read(join(webSrc, 'api', 'client.ts'))

// Every .vue under src, concatenated: a setting may legitimately live on the hijack page
// rather than the settings page, and what matters is that SOME control exists.
function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) walk(p, out)
    else if (name.endsWith('.vue')) out.push(p)
  }
  return out
}
const vueAll = walk(webSrc).map(read).join('\n')

// Fields the server accepts with no control anywhere. Each needs a reason, because an
// unjustified omission is exactly the bug this script exists to find.
const INTENTIONAL = new Map([
  ['server.auth.has_password', 'derived on read; the password itself is write-only and set through its own endpoint'],
  ['server.admin.enabled', 'whether the console exists at all is a bootstrap-time decision'],
  ['logging.ring_lines', 'capacity fixed at construction; listed in need_restart, and an input would promise an effect it cannot have'],
  ['logging.max_size_mb', 'bound to the open log file, same reason as ring_lines'],
  ['logging.max_files', 'bound to the open log file, same reason as ring_lines'],
  // The hijack page owns the rule lists, and it edits them as rows rather than as a
  // comma-separated field. The settings endpoint accepts them for API clients, and
  // saving them here would fight the rules table (two writers, one source of truth).
  ['transparent.include_names', 'edited as rule rows on the hijack page, not as a settings field'],
  ['transparent.exclude_names', 'edited as rule rows on the hijack page, not as a settings field'],
])

// Files that are intentionally not part of the bounded settings surface: extraction
// sources have their own editor and endpoint, and are replaced as a whole list.
const EXEMPT_PATHS = new Set(['sources'])

// ---- struct parsing (one level, recursive by explicit map) ---- //
function structBody(name) {
  const i = apiGo.indexOf('type ' + name + ' struct {')
  if (i < 0) throw new Error('struct not found in api.go: ' + name)
  const j = apiGo.indexOf('\n}', i)
  return apiGo.slice(i, j)
}

// fields returns [{json, typ}] for the directly-declared fields of one struct.
function fields(name) {
  const body = structBody(name)
  const out = []
  for (const line of body.split('\n')) {
    const m = line.match(/^\s*\w+\s+\*?([\w.\[\]]+)\s+`json:"([a-zA-Z0-9_]+)/)
    if (!m) continue
    out.push({ typ: m[1], json: m[2] })
  }
  return out
}

// Struct types that nest inside settingsView, mapped to their type name.
const KNOWN = new Map([
  ['settingsServer', 'settingsServer'],
  ['listenerView', 'listenerView'],
  // Admin carries one field the other two listeners do not (max_ws_conns), so it has
  // its own struct. Without this entry the walker stops at "server.admin" and reports
  // the whole group as unbound -- the script is only as good as its type map.
  ['settingsAdmin', 'settingsAdmin'],
  ['settingsAuth', 'settingsAuth'],
  ['settingsPool', 'settingsPool'],
  ['settingsDial', 'settingsDial'],
  ['settingsTransparent', 'settingsTransparent'],
  ['settingsRefresh', 'settingsRefresh'],
  ['settingsProbe', 'settingsProbe'],
  ['settingsStats', 'settingsStats'],
  ['settingsLogging', 'settingsLogging'],
  ['settingsFixed', 'settingsFixed'],
  ['settingsCheck', 'settingsCheck'],
])

const leaves = []
function walkStruct(type, prefix) {
  for (const f of fields(type)) {
    const path = prefix ? prefix + '.' + f.json : f.json
    const bare = f.typ.replace(/^\*/, '').replace(/^\[\]/, '')
    if (KNOWN.has(bare)) {
      walkStruct(bare, path)
      continue
    }
    leaves.push(path)
  }
}
walkStruct('settingsView', '')

// ---- what the panel binds ---- //
// v-model="form.<name>" or v-model="<name>" — the form's local names are derived from
// the wire names by prefixing the section, so a match is a suffix match either way.
const bound = new Set()
for (const m of vueAll.matchAll(/v-model(?:\.\w+)?="([A-Za-z0-9_.]+)"/g)) {
  const parts = m[1].split('.')
  bound.add(parts[parts.length - 1])
}
// A :value + @input pair (or a computed setter) also counts as a control: not every
// binding is v-model, and requireing one shape would push authors toward worse markup.
for (const m of vueAll.matchAll(/:value="([A-Za-z0-9_.]+)"/g)) {
  const parts = m[1].split('.')
  bound.add(parts[parts.length - 1])
}

// A control counts if the bound name is the wire name or ends with "_<wire name>".
//
// The form uses local aliases (form.http_listen for server.http.listen, form.tunnel_idle
// for pool.tunnel_idle_secs) because one flat namespace cannot carry two different
// "listen" keys. Matching the suffix is what lets a flat form be checked against a nested
// wire shape without a parser; requiring an exact name would report every aliased field
// as missing, which is how a check like this becomes noise and gets deleted.
// Unit aliases: the wire name carries the unit the server stores, while the form names
// the unit the operator types. "recycle_retention_secs" is edited as
// "recycle_retention_hours" because a seconds field for a 7-day retention is unusable.
// Listing the alias here is the point -- a silent skip would hide a genuinely missing
// control, and a rename would put a seconds number in an hours field.
const UNIT_ALIASES = new Map([
  ['recycle_retention_secs', 'recycle_retention_hours'],
  // List editors: the form holds a comma-separated string of the same data, so the
  // control exists but its local name is the plural text field.
  ['exclude_targets', 'exclude_targets_text'],
  ['exclude_ports', 'exclude_ports_text'],
])

const missing = []
for (const p of leaves.sort()) {
  if (EXEMPT_PATHS.has(p) || INTENTIONAL.has(p)) continue
  const leaf = p.split('.').pop()
  const alias = UNIT_ALIASES.get(leaf)
  const hit =
    bound.has(leaf) ||
    [...bound].some((b) => b.endsWith('_' + leaf)) ||
    (alias !== undefined && bound.has(alias))
  if (!hit) missing.push(p)
}

// The TypeScript interface must know the field, or any read needs an `as any` cast --
// and a cast is how a settings field stops being type-checked at all.
// Resolved transitively, not just the SettingsView body.
//
// A field can legitimately be declared on a named sub-interface (AdminListenerView), and
// looking only inside SettingsView reported it as missing while the compiler was perfectly
// happy -- a false positive, which is how a guard script gets deleted. Following the
// referenced interface names keeps the check honest in both directions: a field declared
// NOWHERE is still reported.
const typeBody = (() => {
  const i = clientTs.indexOf('export interface SettingsView {')
  if (i < 0) throw new Error('SettingsView interface not found in client.ts')
  const j = clientTs.indexOf('\n}', i)
  let text = clientTs.slice(i, j)
  const seen = new Set(['SettingsView'])
  for (let pass = 0; pass < 8; pass++) {
    const added = []
    for (const m of text.matchAll(/\b([A-Z][A-Za-z0-9]*View|[A-Z][A-Za-z0-9]*Settings)\b/g)) {
      if (seen.has(m[1])) continue
      const k = clientTs.indexOf('export interface ' + m[1] + ' ')
      if (k < 0) continue
      const e = clientTs.indexOf('\n}', k)
      if (e < 0) continue
      seen.add(m[1])
      added.push(clientTs.slice(k, e))
    }
    if (!added.length) break
    text += '\n' + added.join('\n')
  }
  return text
})()
const typeMissing = leaves.filter((p) => {
  if (EXEMPT_PATHS.has(p) || INTENTIONAL.has(p)) return false
  const leaf = p.split('.').pop()
  return !new RegExp('\\b' + leaf + '\\??:').test(typeBody)
})

if (missing.length) {
  console.error('Server settings with no control anywhere in the panel:')
  for (const m of missing) {
    console.error('  - ' + m + ' (bind it, or add it to INTENTIONAL with a reason)')
  }
}
if (typeMissing.length) {
  console.error('Server settings missing from the client SettingsView interface:')
  for (const m of typeMissing) console.error('  - ' + m)
}
if (missing.length || typeMissing.length) process.exit(1)

console.log(
  'Settings coverage: ' +
    leaves.length +
    ' server leaves, ' +
    INTENTIONAL.size +
    ' intentional, ' +
    EXEMPT_PATHS.size +
    ' exempt, rest bound. OK',
)
