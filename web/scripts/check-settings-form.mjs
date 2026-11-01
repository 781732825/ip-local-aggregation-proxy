#!/usr/bin/env node
// Guards the settings page against its own most expensive class of bug.
//
// SettingsView keeps a `form` mirror of a subset of the server view. A field declared
// there but missing from fill() renders its hardcoded default, and the first save writes
// that default over the real stored value -- silent data loss on a field the operator
// never touched. Four fields (max_fails, fail_cooldown_secs, fixed_max_fails,
// fixed_fail_cooldown_secs) shipped with exactly that bug and no test noticed, because
// vue-tsc happily accepts an assignment that never happens.
//
// This is a source check rather than a component test: there is no browser in CI, and the
// property at stake is structural ("every declared field is populated and sent").
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const vuePath = join(here, '..', 'src', 'views', 'SettingsView.vue')

// The Vue files are checked in with CRLF on Windows while every marker below uses LF,
// so line endings are normalised before anything is matched.
const CR = String.fromCharCode(13)
const LF = String.fromCharCode(10)
const src = readFileSync(vuePath, 'utf8').split(CR).join('')

// Fields that are intentionally write-only: typed by the operator, never read back from
// the server, and sending them empty means "leave unchanged".
const WRITE_ONLY = new Set(['panel_password', 'panel_password2', 'proxy_auth_password'])

function slice(startMarker, endMarker) {
  const i = src.indexOf(startMarker)
  if (i < 0) throw new Error('marker not found: ' + startMarker)
  const j = src.indexOf(endMarker, i)
  if (j < 0) throw new Error('end marker not found after ' + startMarker)
  return src.slice(i, j)
}

const formBody = slice('const form = reactive({', LF + '})')
const declared = [...formBody.matchAll(/^ {2}(\w+):/gm)].map((m) => m[1])

const fillBody = slice('function fill(s: SettingsView)', LF + '}')
const filled = new Set([...fillBody.matchAll(/form\.(\w+) *=/g)].map((m) => m[1]))

// Ends at the return, not at the first blank line: buildPatch has a nested
// patch.server.auth object after a blank line, and cutting there would report those
// two fields as unsent.
const patchBody = slice('function buildPatch(): any {', LF + '  return patch')
// A field can reach the wire through a helper instead of a direct ": form.x".
//
// exclude_targets_text is a comma-separated editor for a list, so the patch calls
// splitList(form.exclude_targets_text) rather than passing the string. Both shapes are
// "the operator's edit is submitted"; only one is a plain assignment, and a check that
// only recognised the second would pressure the next author into a worse data model
// (a real array in the form) just to satisfy a linter.
const sent = new Set([
  ...[...patchBody.matchAll(/:\s*form\.(\w+)/g)].map((m) => m[1]),
  ...[...patchBody.matchAll(/\(\s*form\.(\w+)/g)].map((m) => m[1]),
  ...[...patchBody.matchAll(/form\.(\w+)\s*\)/g)].map((m) => m[1]),
])

const problems = []

for (const f of declared) {
  if (WRITE_ONLY.has(f)) continue
  if (!filled.has(f)) {
    problems.push(
      f +
        ': declared in form but never assigned in fill() -- the page shows its hardcoded ' +
        'default and the next save writes that over the stored value',
    )
  }
  if (!sent.has(f)) {
    problems.push(f + ': declared in form but never included in buildPatch() -- editing it does nothing')
  }
}

if (declared.length === 0) {
  problems.push('parsed no form fields; the file structure changed and this check is blind')
}

if (problems.length) {
  console.error('SettingsView form/load/save mismatch:')
  for (const p of problems) console.error('  - ' + p)
  process.exit(1)
}

console.log(
  'SettingsView: ' +
    declared.length +
    ' fields, ' +
    (declared.length - WRITE_ONLY.size) +
    ' loaded+sent, ' +
    WRITE_ONLY.size +
    ' write-only. OK',
)
