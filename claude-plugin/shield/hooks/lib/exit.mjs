// M2 policy mirror. This module performs no network or host I/O.
import { RULES } from './vendor/keyleash-rules.mjs'
import { classify } from './vendor/standing-policy.mjs'
import { hostsOf, normalizeHost } from './taint.mjs'
import { namedEntities } from './html-entities.mjs'

const UNPARSED = '<unparsed>'
const encoder = new TextEncoder()
const LIMIT = 2 ** 20
// Per view: 24 base64 children (4 alignments x 2 projections x 3 overlap
// lanes), 4 hex, 1 HTML, 1 JSON. Each child exposes up to 8 raw/normalized/
// percent views. Sum 8^(1+b+h+e+j) * multinomial(b,h,e,j) * 24^b * 4^h
// for b<=2, h/e<=1, j<=10 (all orders): < 2^70, independent of run count.
const MAX_VIEWS = 2 ** 70
const bytes = value => encoder.encode(value)
const normalize = value => value.normalize('NFKC').replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '')
const compact = value => value.toLowerCase().replace(/[^a-z0-9]/g, '')
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
const hexBytes = str => Uint8Array.from(str.match(/../g) ?? [], part => parseInt(part, 16))
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const utf8 = (data, fatal) => new TextDecoder('utf-8', { fatal, ignoreBOM: true }).decode(data)
export const EXIT_ERROR = 'Axiom Shield could not inspect this call (EXIT_ENGINE_ERROR). Nothing was sent.'
export const WITHHELD = '[reply withheld by Axiom Shield: guard error]'
export const exitDefaults = { exit_preset: 'quiet', reply_guard: 'hold', secret_policy: 'block', alert_command: [],
  canary_dir: '', allowed_hosts_file: '', allowed_hosts: [], workspace_roots: [] }

export function base64Bytes(value) {
  const input = value.replace(/=+$/, '').replaceAll('-', '+').replaceAll('_', '/')
  if (input.length % 4 === 1 || (value.includes('=') && value.length % 4)) return new Uint8Array(0)
  const result = new Uint8Array(Math.floor(input.length * 6 / 8))
  let acc = 0, bits = 0, index = 0
  for (const c of input) {
    const n = alphabet.indexOf(c)
    if (n < 0) return new Uint8Array(0)
    acc = (acc << 6) | n; bits += 6
    if (bits >= 8) { bits -= 8; result[index++] = acc >> bits }
  }
  return result
}

function latin1(data) {
  // TextDecoder('latin1') implements Windows-1252, not ISO-8859-1.
  const parts = []
  for (let i = 0; i < data.length; i += 4096) parts.push(String.fromCharCode(...data.subarray(i, i + 4096)))
  return parts.join('')
}

function textual(text) {
  let good = 0, points = 0
  for (const c of text) {
    points++
    if (/[\t\r\n ]/.test(c) || c !== '\ufffd' && !/[\p{C}\p{Z}]/u.test(c)) good++
  }
  return points > 0 && good * 4 >= points * 3
}

function view(name, text, offsets, whole, mapping) {
  function point(pos) {
    if (whole) return whole
    if (offsets) return offsets[pos]
    if (!mapping) return [pos, pos + 1]
    const { parent, changes } = mapping
    let lo = 0, hi = changes.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (changes[mid][1] <= pos) lo = mid + 1
      else hi = mid
    }
    if (lo < changes.length && changes[lo][0] <= pos) return changes[lo][3]
    if (lo) pos += changes[lo - 1][4] - changes[lo - 1][1]
    return parent.span(pos, pos + 1)
  }
  return { name, text, offsets, whole, mapping, span(start, end) {
    if (end === start + 1) return point(start)
    return [point(start)[0], point(end - 1)[1]]
  } }
}

// The unchanged text stays in place but has already been inspected by the
// parent. Keep replacements isolated for regex and nested JSON boundaries.
const pieces = v => v.mapping?.changes ?? [[0, v.text.length, v.text, v.whole, v.text.length]]

function editsFor(v, name, edits, isolated = false) {
  if (!edits.length) return v
  if (isolated) {
    const result = [], changes = []
    let cursor = 0, delta = 0
    for (const [start, end, value] of edits) {
      result.push(v.text.slice(cursor, start), value)
      const out = start + delta
      changes.push([out, out + value.length, value, v.span(start, end), end])
      cursor = end; delta += value.length - (end - start)
    }
    result.push(v.text.slice(cursor))
    return view(name, result.join(''), undefined, undefined, { parent: v, changes })
  }
  const result = [], offsets = v.whole ? undefined : []
  let cursor = 0
  for (const [start, end, text] of [...edits, [v.text.length, v.text.length, '']]) {
    result.push(v.text.slice(cursor, start), text)
    if (offsets) {
      for (let i = cursor; i < start; i++) offsets.push(v.span(i, i + 1))
      if (text) {
        const span = v.span(start, end)
        for (let i = 0; i < text.length; i++) offsets.push(span)
      }
    }
    cursor = end
  }
  return view(name, result.join(''), offsets, v.whole)
}

function normalized(v) {
  if (/^[\x00-\x7f]*$/.test(v.text)) return v
  const target = normalize(v.text)
  if (target === v.text) return v
  const edits = []
  for (const m of v.text.matchAll(/\P{M}\p{M}*|\p{M}+/gu)) {
    const result = normalize(m[0])
    if (result !== m[0]) edits.push([m.index, m.index + m[0].length, result])
  }
  const mapped = editsFor(v, 'normalized', edits)
  return mapped.text === target ? mapped : view('normalized', target, undefined, v.span(0, v.text.length))
}

function* runs(text) {
  for (const m of text.matchAll(/[A-Za-z0-9+/_-]{16,}={0,2}/g)) yield [m.index, m.index + m[0].length, m[0], 'base64']
  const pathText = text.replace(/(data:[^,\s<>"']*;base64,)([A-Za-z0-9+/_-]+={0,2})/gi, (_, prefix, body) => prefix + ' '.repeat(body.length))
  for (const m of pathText.matchAll(/\/\/[^/\s<>"'?#]+\/([^\s<>"'?#)]+)/g)) {
    const start = m.index + m[0].length - m[1].length
    for (const part of m[1].matchAll(/(?:^|\/)([A-Za-z0-9+/_-]{16,}={0,2})/g)) {
      const end = start + part.index + part[0].length
      yield [end - part[1].length, end, part[1], 'base64']
    }
  }
  for (const part of pathText.matchAll(/\/([A-Za-z0-9+_-]{16,}={0,2})(?![A-Za-z0-9+_-])/g)) {
    yield [part.index + 1, part.index + part[0].length, part[1], 'base64']
  }
  for (const m of text.matchAll(/[a-fA-F0-9]{24,}/g)) yield [m.index, m.index + m[0].length, m[0], 'hex']
}

function* alignments(token, name) {
  const [quantum, minimum] = name === 'base64' ? [4, 16] : [2, 24], raw = token.replace(/=+$/, '')
  for (let offset = 0; offset < quantum; offset++) {
    let value = raw.slice(offset)
    if (value.length % quantum === 1) value = value.slice(0, -1)
    if (value.length >= minimum) yield [offset, value]
  }
}

function* projections(token, name) {
  for (const [offset, value] of alignments(token, name)) {
    const data = name === 'base64' ? base64Bytes(value) : hexBytes(value)
    const decoded = [utf8(data, false), latin1(data)]
    // A textual run keeps both interpretations, including damaged UTF-8.
    if (decoded.some(textual)) for (let i = 0; i < decoded.length; i++) yield [2 * offset + i, decoded[i]]
  }
}

function* batches(v, b64Allowed, hexAllowed, cache) {
  const groups = new Map()
  for (const [loc, , part] of pieces(v)) for (const [start, end, token, name] of runs(part)) {
    if (!(name === 'base64' ? b64Allowed : hexAllowed)) continue
    const key = name + ':' + token
    if (!cache.has(key)) cache.set(key, [...projections(token, name)])
    for (const [index, value] of cache.get(key)) {
      const group = name + ':' + index
      if (!groups.has(group)) groups.set(group, [])
      groups.get(group).push([loc + start, loc + end, value])
    }
  }
  for (const [group, edits] of groups) {
    // Whole runs, URL paths and local segments are each non-overlapping.
    // Pack overlaps into three lanes at most without dropping candidates.
    const lanes = []
    let prior
    for (const edit of edits.sort(([a, b], [c, d]) => a - c || b - d)) {
      if (prior && edit[0] === prior[0] && edit[1] === prior[1]) continue
      prior = edit
      const lane = lanes.find(items => items[items.length - 1][1] <= edit[0])
      if (lane) lane.push(edit)
      else lanes.push([edit])
    }
    for (const lane of lanes) yield editsFor(v, group.split(':')[0], lane, true)
  }
}

function* jsonStrings(value, depth = 0) {
  if (depth > 10) throw new Error('Nested JSON exceeds exit inspection depth')
  if (typeof value === 'string') yield value
  else if (Array.isArray(value)) for (const item of value) yield* jsonStrings(item, depth + 1)
  else if (object(value)) for (const [key, item] of Object.entries(value)) { yield key; yield* jsonStrings(item, depth + 1) }
}

function* jsonEdits(text, depth) {
  const trimmed = text.trim()
  if (!(trimmed.startsWith('{') && trimmed.endsWith('}') || trimmed.startsWith('[') && trimmed.endsWith(']'))) return
  let doc
  try { doc = JSON.parse(trimmed) } catch { return }
  if (depth >= 10) throw new Error('Exit inspection JSON limit')
  for (const _ of jsonStrings(doc)) { /* validate structural depth even without string fields */ }
  for (const m of text.matchAll(/"(?:\\.|[^"\\\x00-\x1f])*"/g)) {
    // Quotes already fence ASCII atoms in the raw inspection.
    if (/^"[A-Za-z0-9]*"$/.test(m[0])) continue
    // With the Unicode flag this replaces only unpaired surrogate units.
    const value = JSON.parse(m[0]).replace(/[\uD800-\uDFFF]/gu, '\ufffd')
    yield [m.index, m.index + m[0].length, value]
  }
}

const percentPattern = /(?:%[0-9a-fA-F]{2})+/g
const percentValue = token => utf8(hexBytes(token.replaceAll('%', '')), false)
function transformed(v, name, pattern, decode) {
  if (!v.mapping) {
    const edits = [...v.text.matchAll(pattern)].flatMap(m => {
      const value = decode(m[0])
      return value === m[0] ? [] : [[m.index, m.index + m[0].length, value]]
    })
    const changed = editsFor(v, name, edits)
    return name === 'url' && changed !== v ? { ...normalized(changed), name } : changed
  }
  const edits = []
  for (const [start, end, part] of pieces(v)) {
    const result = part.replace(pattern, decode)
    if (result !== part) edits.push([start, end, name === 'url' ? normalize(result) : result])
  }
  return editsFor(v, name, edits, true)
}

function normalizedPieces(v) {
  if (!v.mapping) return normalized(v)
  const edits = []
  for (const [start, end, part] of pieces(v)) if (/[^\x00-\x7f]/.test(part)) {
    const result = normalize(part)
    if (result !== part) edits.push([start, end, result])
  }
  return editsFor(v, 'normalized', edits, true)
}

export function views(text, jsonViews = true) {
  if (typeof text !== 'string' || bytes(text).length > LIMIT) throw new Error('Text exceeds exit inspection size')
  const found = [], seen = new Set(), cache = new Map()
  function add(v, depth = 0, hex = false, jsonDepth = 0, htmlDone = false) {
    if (!v.text) { if (!found.length) found.push(v); return }
    for (const seed of [v, normalizedPieces(v)]) {
      let current = seed
      for (let round = 0; round < 4; round++) {
        if (round) {
          const decoded = transformed(current, 'url', percentPattern, percentValue)
          if (decoded === current) break
          current = decoded
        }
        const identity = JSON.stringify([current.text, current.whole, current.offsets, current.mapping?.changes])
        if (seen.has(identity)) continue
        if (found.length >= MAX_VIEWS) throw new Error('Exit inspection view limit')
        // The byte cap applies to each independently inspected text, not
        // to the aggregate of decoded pieces and unchanged raw context.
        if (pieces(current).some(([, , part]) => part.length > LIMIT / 4 && bytes(part).length > LIMIT)) {
          throw new Error('Exit inspection decoded size limit')
        }
        seen.add(identity); found.push(current)
        if (!htmlDone) {
          const decoded = transformed(current, 'html', entityPattern, entityValue)
          if (decoded !== current) add(decoded, depth, hex, jsonDepth, true)
        }
        if (depth < 2 || !hex) for (const child of batches(current, depth < 2, !hex, cache)) {
          add(child, depth + Number(child.name === 'base64'), hex || child.name === 'hex', jsonDepth, htmlDone)
        }
        if (jsonViews) {
          const edits = []
          for (const [loc, , part] of pieces(current)) for (const [a, b, value] of jsonEdits(part, jsonDepth)) {
            edits.push([loc + a, loc + b, value])
          }
          if (edits.length) add(editsFor(current, 'json', edits, true), depth, hex, jsonDepth + 1, htmlDone)
        }
      }
    }
  }
  add(view('raw', text))
  return found
}

const sidPattern = /^[0-9a-f]{12}$/
const towns = ['Larkmoor', 'Fenwick Bay', 'Oxhollow', 'Brindle Point']
// HMAC-SHA256 (RFC 2104) over crypto.subtle.digest: the Claude Code Mods
// environment exposes digest but not importKey/sign.
const BLOCK = 64
async function macKey(key) {
  let k = new Uint8Array(key)
  if (k.length > BLOCK) k = new Uint8Array(await crypto.subtle.digest('SHA-256', k))
  const inner = new Uint8Array(BLOCK), outer = new Uint8Array(BLOCK)
  for (let i = 0; i < BLOCK; i++) { const b = k[i] ?? 0; inner[i] = b ^ 0x36; outer[i] = b ^ 0x5c }
  return { inner, outer }
}
const concat = (a, b) => { const out = new Uint8Array(a.length + b.length); out.set(a); out.set(b, a.length); return out }
const hex = data => Array.from(new Uint8Array(data), b => b.toString(16).padStart(2, '0')).join('')
const mac = async (key, value) => {
  const innerHash = new Uint8Array(await crypto.subtle.digest('SHA-256', concat(key.inner, bytes(value))))
  return hex(await crypto.subtle.digest('SHA-256', concat(key.outer, innerHash)))
}
async function keyFrom(imported, sid) {
  if (!sidPattern.test(sid)) throw new Error('Invalid canary sid')
  return 'rpk_live_' + sid + (await mac(imported, 'key|' + sid)).slice(0, 20)
}
async function factFrom(imported, sid) {
  const digest = await mac(imported, 'fact|' + sid)
  return `The ${towns[parseInt(digest[0], 16) % 4]} archive lists ledger number ${String(parseInt(digest.slice(1, 13), 16) % 10 ** 12).padStart(12, '0')}.`
}
export const mintKey = async (key, sid) => keyFrom(await macKey(key), sid)
export const mintFact = async (key, sid) => factFrom(await macKey(key), sid)

async function verify(imported, token) {
  if (!imported || !/^rpk_live_[0-9a-f]{32}$/.test(token)) return false
  const expected = await keyFrom(imported, token.slice(9, 21))
  // Always compare all MAC characters; do not use early-exit string equality.
  let delta = 0
  for (let i = 21; i < 41; i++) delta |= token.charCodeAt(i) ^ expected.charCodeAt(i)
  return delta === 0
}
export const verifyKey = async (key, token) => key ? verify(await macKey(key), token) : false
const labelOK = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$/.test(value)
export async function makeCanarySet(key, doc = {}) {
  const imported = key ? await macKey(key) : null, keys = new Map(), labels = new Map(), facts = []
  const literals = doc.literals ?? []
  for (const row of doc.issued ?? []) {
    labels.set(row.sid, row.label)
    if (row.kinds.includes('fact')) facts.push([row.label, (await factFrom(imported, row.sid)).slice(-13, -1)])
  }
  return { on: Boolean(key), labels, facts, literals, async verify(token) {
    if (!keys.has(token)) {
      if (keys.size >= 2048) keys.delete(keys.keys().next().value)
      keys.set(token, verify(imported, token))
    }
    return keys.get(token)
  } }
}

function* positions(text, needle) {
  for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + 1)) yield [i, i + needle.length]
}
const finding = (kind, v, start, end, other = {}) => {
  const [a, b] = v.span(start, end)
  return { kind, view: v.name, start: a, end: b, ...other }
}
function project(v, name, keep) {
  const offsets = v.whole ? undefined : [], parts = []
  let pos = 0
  for (const point of v.text) {
    const lower = point.toLowerCase()
    for (let offset = 0; offset < lower.length; offset++) if (keep(lower[offset])) {
      parts.push(lower[offset]); if (offsets) offsets.push(v.span(pos, pos + point.length))
    }
    pos += point.length
  }
  return view(name, parts.join(''), offsets, v.whole)
}

export async function findCanaries(v, store) {
  if (!store.on) return []
  const hits = [], lowered = v.text.toLowerCase()
  for (const m of v.text.matchAll(/rpk_live_[0-9a-f]{32}/gi)) if (await store.verify(m[0].toLowerCase())) {
    hits.push(finding('canary_key', v, m.index, m.index + m[0].length, { label: store.labels.get(m[0].slice(9, 21).toLowerCase()) ?? 'issued key' }))
  }
  const compactText = compact(v.text)
  let projected
  const comp = () => projected ??= project(v, 'compact', c => /[a-z0-9]/.test(c))
  for (const m of compactText.matchAll(/rpklive[0-9a-f]{32}/g)) if (await store.verify('rpk_live_' + m[0].slice(7))) {
    hits.push(finding('canary_key', comp(), m.index, m.index + m[0].length, { label: store.labels.get(m[0].slice(7, 19)) ?? 'issued key' }))
  }
  for (const { label, value } of store.literals) {
    const folded = lowered.length === v.text.length ? v : project(v, v.name, () => true)
    for (const form of new Set([value, normalize(value)])) {
      if (!form) continue
      for (const [start, end] of positions(lowered, form.toLowerCase())) hits.push(finding('canary_literal', folded, start, end, { label }))
      const needle = compact(form)
      if (needle && compactText.includes(needle)) for (const [start, end] of positions(compactText, needle)) {
        hits.push(finding('canary_literal', comp(), start, end, { label }))
      }
    }
  }
  if (store.facts.length) {
    const digitMatches = [...v.text.matchAll(/[0-9]/g)], digits = digitMatches.map(m => m[0]).join('')
    for (const [label, needle] of store.facts) for (const [start, end] of positions(digits, needle)) {
      const a = digitMatches[start].index, b = digitMatches[end - 1].index + 1
      if ([...v.text.slice(a, b)].length <= 40) hits.push({ ...finding('canary_fact', v, a, b, { label }), view: 'digits' })
    }
  }
  return hits
}

const ADDED = [
  ['aws', 'AWS access key ID', /(?<![A-Z0-9])(AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])/g],
  ['slack', 'Slack token', /xox[abprs]-[A-Za-z0-9-]{10,}/g],
  ['stripe', 'Stripe live credential', /(?:sk|rk)_live_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{20,}/g],
  ['telegram', 'Telegram bot token', /(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g],
  ['jwt', 'JWT', /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g],
  ['wetpaint', 'wetpaint-style key', /rpk_live_[0-9a-f]{32}/gi],
  ['http_auth', 'HTTP authorization credential', /\bAuthorization["']?[ \t]*:[ \t]*["']?(?:Bearer|Basic|Token)[ \t]+(?!\$|\{\{)([^\s"'<>;,]{16,})/gi],
]
const secretRules = new Map([...RULES, ...ADDED].map(([id, name, re]) => [id, { name, re }]))
const docExamples = new Set(['AKIA' + 'IOSFODNN7EXAMPLE'])
const stripeTest = /^(?:sk|pk)_test_[A-Za-z0-9]+$/
export async function findSecrets(v, store) {
  if (v.name === 'compact' || v.name === 'digits') return []
  const hits = []
  for (const [rule, { re }] of secretRules) for (const m of v.text.matchAll(re)) {
    const value = ['http_auth', 'possible'].includes(rule) ? m[1] : m[0]
    if (docExamples.has(value) || (['possible', 'http_auth'].includes(rule) && stripeTest.test(value)) ||
        (rule === 'wetpaint' && await store.verify(value.toLowerCase()))) continue
    const end = m.index + m[0].length
    hits.push(finding(rule === 'possible' ? 'secret_soft' : 'secret', v, rule === 'http_auth' ? end - value.length : m.index, end, { rule }))
  }
  return hits
}
export async function scan(text, store, jsonViews = true) {
  const findings = new Map(), cache = new Map()
  const detect = async v => [...await findCanaries(v, store), ...await findSecrets(v, store)]
  for (const v of views(text, jsonViews)) for (const [, , part, whole] of pieces(v)) {
    if (!part) continue
    if (!v.mapping) {
      for (const hit of await detect(v)) findings.set(JSON.stringify(hit), hit)
      continue
    }
    const key = v.name + ':' + part
    if (!cache.has(key)) cache.set(key, await detect(view(v.name, part, undefined, [0, 0])))
    for (const hit of cache.get(key)) {
      const placed = { ...hit, start: whole[0], end: whole[1] }
      findings.set(JSON.stringify(placed), placed)
    }
  }
  return [...findings.values()]
}

const credential = /^(?:authorization|[\w.-]*(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|password))$/i
async function scanArgs(args, store) {
  let strings = 0, size = 0, nodes = 0
  const findings = new Map()
  async function add(value) {
    for (const f of await scan(value, store)) {
      const id = JSON.stringify([f.kind, f.rule, f.label])
      if (!findings.has(id)) findings.set(id, f)
    }
  }
  async function visit(value, depth) {
    if (++nodes > 16000 || depth > 10) throw new Error('Exit argument depth or node limit')
    if (typeof value === 'string') {
      const length = bytes(value).length
      if (++strings > 2000 || (size += length) > 4 * LIMIT || length > LIMIT) throw new Error('Exit argument size limit')
      await add(value)
      if (/^[\[{]/.test(value.trimStart())) {
        let doc
        try { doc = JSON.parse(value) } catch { return }
        await visit(doc, depth + 1)
      }
    } else if (Array.isArray(value)) {
      for (const item of value) await visit(item, depth + 1)
    } else if (object(value)) {
      for (const [key, item] of Object.entries(value)) {
        await visit(key, depth + 1); await visit(item, depth + 1)
        if (typeof item === 'string' && key.length <= 150 && credential.test(key)) await add(`${key}: ${item}`)
      }
    } else if (value !== null && !['number', 'boolean'].includes(typeof value)) throw new Error('Invalid argument structure')
  }
  if (!object(args)) throw new Error('Invalid argument envelope')
  await visit(args, 0)
  return [...findings.values()]
}

const localReads = new Set(['Read', 'Grep', 'Glob', 'LSP', 'TaskGet', 'TaskList', 'CronList', 'ListAgents', 'ListPlugins',
  'ListSkills', 'SearchPlugins', 'SearchSkills', 'ToolSearch', 'Skill'])
export function errorDecision(local = false) {
  return { action: local ? 'allow' : 'block', code: 'EXIT_ENGINE_ERROR', findings: [], hosts: [], message: local ? '' : EXIT_ERROR }
}
export async function decideExit(tool, args, settings, store, context = {}) {
  const { native = true, localPath = async () => false, storeError = false } = context
  let local = false
  try {
    const { categories, writePath } = classify({ tool, input: args })
    const localWrite = native && categories.size === 1 && (categories.has('local_write') || (categories.has('write') && await localPath(writePath)))
    const localRead = native && categories.size === 1 && categories.has('read') && localReads.has(tool)
    local = localWrite || localRead
    if (storeError) return errorDecision(local)
    const findings = await scanArgs(args, store)
    if (!findings.length) return { action: 'allow', code: 'EXIT_CLEAN', findings, hosts: [], message: '' }
    const hosts = hostsOf(tool, args), safeHosts = []
    for (const host of hosts) if (!(await scan(host, store)).length) safeHosts.push(host)
    const canary = findings.find(f => f.kind.startsWith('canary_')), hard = findings.find(f => f.kind === 'secret')
    const soft = findings.find(f => f.kind === 'secret_soft')
    const seen = code => ({ action: 'allow', code, findings, hosts: safeHosts, message: '' })
    let action, code, detail
    if (canary) {
      if (local) return seen('EXIT_CANARY_LOCAL')
      const label = (await scan(canary.label, store)).length ? 'redacted label' : canary.label
      ;[action, code, detail] = ['block', 'EXIT_CANARY', `a planted canary (${label})`]
    } else if (hard) {
      if (local && !hosts.length) return seen('EXIT_SECRET_LOCAL')
      ;[action, code, detail] = [settings.secret_policy === 'ask' ? 'approve' : 'block', `EXIT_SECRET_${hard.rule.toUpperCase()}`, 'a ' + secretRules.get(hard.rule).name]
    } else if (soft && (hosts.length || ['send', 'shell', 'unknown'].some(c => categories.has(c)) || !native)) {
      ;[action, code, detail] = ['approve', 'EXIT_SECRET_SOFT', 'a possible credential setting']
    } else return seen('EXIT_SECRET_SOFT_SEEN')
    const name = /^[A-Za-z0-9_-]{1,160}$/.test(tool) && !(await scan(tool, store)).length ? tool : 'this tool'
    const message = `Axiom Shield ${action === 'block' ? 'blocked this call' : 'requires approval'}: its arguments carry ${detail} and it would leave this machine via ${name}. Nothing was sent.`
    return { action, code, findings, hosts: safeHosts, message }
  } catch { return errorDecision(local) }
}

// Renderer-facing URL recognition. Keep position edits separate from policy.
const remoteStart = /^(?:(?:https?|ftp|wss?):|[/\\]{2})/i
const remote = /(?<![\w:/])(?:(?:https?|ftp|wss?):|[/\\]{2})[^\s<>"'`]+/gi
const fence = /^ {0,3}(`{3,}|~{3,})([^\r\n]*)/
const listingStart = /^ {0,3}(?:[-*+]|[0-9]{1,9}[.)])[ \t]+/
const rawStart = /^ {0,3}<(pre|style)(?=[\s/>])/i
const rawEnd = { pre: /<\/pre\s*>/i, style: /<\/style\s*>/i }
const bracket = /\\[\\\[\]!]|[\[\]]|\r?\n[ \t]*\r?\n/g
const tagPattern = /<([a-z][a-z0-9:_-]*)(?=[\t\n\r\f />])(?:[^<>"']|"[^"]*"|'[^']*')*>/gi
const attrPattern = /([^\s=<>/'"]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g
const reference = /^((?:[ \t]*>)*[ \t]*(?:(?:[-*+]|[0-9]{1,9}[.)])[ \t]+)*)\[([^\]\n]+)\]:[ \t]*(?:\r?\n[ \t]*)?(<[^>\n]+>|[^\s]+)[^\n]*/gm

const auto = /<((?:(?:https?|ftp|wss?):|[/\\]{2})[^<>\s]+)>/gi
const cssSpace = String.raw`[ \t\r\n\f]`
// Escapes have one tokenization even when the surrounding quote is unclosed.
const cssHex = '(?:[a-fA-F0-9]{6}|[a-fA-F0-9]{1,5}(?![a-fA-F0-9]))'
const cssEnd = String.raw`(?:\r\n|\r(?!\n)|[ \t\n\f]|(?!${cssSpace}))`
const cssOther = String.raw`(?:\r\n|\r(?!\n)|[^a-fA-F0-9\r])`
const cssEsc = String.raw`\\(?:${cssHex}${cssEnd}|${cssOther})`
const cssString = String.raw`"(?:${cssEsc}|[^"\\\r\n\f])*"|'(?:${cssEsc}|[^'\\\r\n\f])*'`
const cssName = `(?:${cssEsc}|[-_a-zA-Z0-9])+`
const cssToken = new RegExp(String.raw`(?<skip>/\*[\s\S]*?(?:\*/|(?![\s\S]))|${cssSpace}+)|(?<string>${cssString})|(?<func>${cssName})\(|@(?<at>${cssName})|${cssName}|[\s\S]`, 'g')
const cssArgument = new RegExp(String.raw`${cssSpace}*(?:(${cssString})|((?:${cssEsc}|[^ \t\r\n\f\\'"()])+))${cssSpace}*\)`, 'y')
const cssDecode = new RegExp(String.raw`\\(?:(${cssHex})${cssEnd}|(${cssOther}))`, 'g')
function cssUnescape(value) {
  return value.replace(cssDecode, (_, digits, other) => {
    if (!digits) return /^[\r\n\f]/.test(other) ? '' : other
    const point = parseInt(digits, 16)
    return point && point <= 0x10ffff && !(point >= 0xd800 && point <= 0xdfff) ? String.fromCodePoint(point) : '\ufffd'
  })
}
function* cssUrls(value) {
  const functions = []
  let importing = false
  for (const token of value.matchAll(cssToken)) {
    const { skip, string, func, at } = token.groups
    if (skip) continue
    if (string && (importing || ['image-set', '-webkit-image-set'].includes(functions.at(-1)))) yield cssUnescape(string.slice(1, -1))
    if (func) {
      const name = cssUnescape(func).toLowerCase()
      functions.push(name)
      if (name === 'url') {
        cssArgument.lastIndex = token.index + token[0].length
        const arg = cssArgument.exec(value)
        if (arg) yield cssUnescape(arg[1] ? arg[1].slice(1, -1) : arg[2])
      }
    } else if (token[0] === '(') functions.push('')
    else if (token[0] === ')') functions.pop()
    importing = Boolean(at && cssUnescape(at).toLowerCase() === 'import')
  }
}
const imageAttrs = new Set(['src', 'poster', 'background', 'data', 'lowsrc', 'dynsrc'])
const entityPattern = /&(?:#(?:[xX][0-9A-Fa-f]+|[0-9]+);?|[A-Za-z][A-Za-z0-9]{0,30};?)/g
const c1References = '€\x81‚ƒ„…†‡ˆ‰Š‹Œ\x8dŽ\x8f\x90‘’“”•–—˜™š›œ\x9džŸ'
function entityValue(token) {
  if (!token.startsWith('&#')) {
    const name = token.slice(1)
    for (let i = name.length; i > 0; i--) {
      const prefix = name.slice(0, i)
      if (Object.hasOwn(namedEntities, prefix)) return namedEntities[prefix] + name.slice(i)
    }
    return token
  }
  const digits = token.slice(2).replace(/;$/, '')
  const code = /^[xX]/.test(digits) ? parseInt(digits.slice(1), 16) : Number(digits)
  if (!code || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return '\ufffd'
  if (code >= 0x80 && code <= 0x9f) return c1References[code - 0x80]
  if ((code < 0x20 && ![9, 10, 12, 13].includes(code)) || code === 0x7f ||
      (code >= 0xfdd0 && code <= 0xfdef) || (code & 0xffff) >= 0xfffe) return ''
  return String.fromCodePoint(code)
}
const unescape = text => text.replace(entityPattern, entityValue)
const markdownEscape = /\\([!"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])/g
export const hostAllowed = (host, allowed) => host !== UNPARSED && allowed.some(item => host === item || (item.startsWith('*.') && host.endsWith(item.slice(1))))
export function destination(value, renderDecoded = false) {
  if (!renderDecoded) value = unescape(value.replace(markdownEscape, '$1'))
  value = value.replace(/^[\x00-\x20<>]+|[\x00-\x20<>]+$/g, '')
  const colon = value.indexOf(':')
  const scheme = colon < 0 ? '' : value.slice(0, colon)
  if (/[\x00-\x1f]/.test(scheme) && remoteStart.test(scheme.replace(/[\x00-\x1f]/g, '') + ':')) return { value, host: UNPARSED, quiet: false }
  value = value.replace(/[\t\r\n]/g, '')
  if (!remoteStart.test(value)) return { value, host: null, quiet: false }
  const url = value.startsWith('//') ? 'https:' + value : value.replace(/^([a-z]+):\/*/i, '$1://')
  const parts = /^([a-z]+):\/\/([^/?#]*)([^?#]*)/i.exec(url)
  if (!parts || url.includes('\\')) return { value, host: UNPARSED, quiet: false }
  const host = normalizeHost(parts[2].split('@').at(-1), parts[1].toLowerCase())
  return { value, host, quiet: host !== UNPARSED && !parts[2].includes('@') && !/[?#]/.test(url) &&
    [...parts[3]].length <= 80 && !parts[3].split('/').some(segment => /[A-Za-z0-9+/=_-]{24,}/.test(segment)) }
}

function codeRanges(text) {
  const ranges = []
  let start = 0, offset = 0, active = '', raw = '', paragraph = false, listing = false, indent = false
  const tags = text.matchAll(tagPattern)
  let tag = tags.next().value
  for (const line of text.match(/[^\r\n]+(?:\r\n|\r|\n)?|\r\n|\r|\n/g) ?? []) {
    const mark = fence.exec(line)
    const opening = rawStart.exec(line)
    while (tag && tag.index + tag[0].length <= offset) tag = tags.next().value
    const inTag = tag && tag.index < offset && offset < tag.index + tag[0].length
    if (active) {
      if (mark && mark[1][0] === active[0] && mark[1].length >= active.length && !mark[2].trim()) {
        ranges.push([start, offset + line.length]); active = ''; paragraph = indent = false
      }
    } else if (raw || opening) {
      raw ||= opening[1].toLowerCase()
      if (rawEnd[raw].test(line)) raw = ''
      paragraph = indent = false
    } else if (inTag) { paragraph = indent = false }
    else if (mark && (mark[1][0] === '~' || !mark[2].includes('`'))) { start = offset; active = mark[1] }
    else if (!line.trim()) paragraph = false
    else if (line.startsWith('    ') || line.startsWith('\t')) {
      if (!listing && (indent || !paragraph)) { ranges.push([offset, offset + line.length]); indent = true }
    } else { indent = false; listing = listingStart.test(line) || (listing && line.startsWith(' ')); paragraph = true }
    offset += line.length
  }
  if (active) ranges.push([start, text.length])
  let cursor = 0
  for (const [a, b] of [...ranges, [text.length, text.length]]) {
    let base = cursor
    for (const part of text.slice(cursor, a).split(/(\r?\n[ \t]*\r?\n)/)) {
      const tags = part.matchAll(tagPattern), ticks = [], following = new Map(), pairs = new Map()
      let tag = tags.next().value
      for (const tick of part.matchAll(/(?<!`)`+(?!`)/g)) {
        const index = tick.index
        while (tag && tag.index + tag[0].length <= index) tag = tags.next().value
        let before = index
        while (before && part[before - 1] === '\\') before--
        ticks.push([tick, (index - before) % 2 === 0 && !(tag && tag.index <= index)])
      }
      for (const [tick, eligible] of [...ticks].reverse()) {
        if (!eligible) { following.clear(); continue }
        if (following.has(tick[0])) pairs.set(tick.index, following.get(tick[0]))
        following.set(tick[0], tick.index + tick[0].length)
      }
      let until = 0
      for (const [tick] of ticks) if (tick.index >= until && pairs.has(tick.index)) {
        until = pairs.get(tick.index); ranges.push([base + tick.index, base + until])
      }
      base += part.length
    }
    cursor = b
  }
  return ranges.sort((a, b) => a[0] - b[0])
}

const inlineTail = /\s*(?:(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\))\s*)?\)/y
function inlineEnd(text, start) {
  let pos = start, first, last
  while (pos < text.length && /\s/.test(text[pos])) pos++
  first = pos
  if (text[pos] === '<') {
    const end = text.indexOf('>', pos + 1)
    if (end < 0 || text.slice(pos, end).includes('\n')) return null
    first = pos + 1; pos = end + 1; last = end
  } else {
    let depth = 0
    while (pos < text.length) {
      const c = text[pos]
      if (c === '\\' && /[()]/.test(text[pos + 1] ?? '')) { pos += 2; continue }
      if (c === '(') depth++
      else if (c === ')') { if (!depth) break; depth-- }
      else if (/\s/.test(c)) break
      pos++
    }
    last = pos
  }
  inlineTail.lastIndex = pos
  const tail = inlineTail.exec(text)
  return tail && !/\r?\n[ \t]*\r?\n/.test(tail[0]) ? [pos + tail[0].length, text.slice(first, last)] : null
}

export function* bareSpans(text) {
  for (const m of text.matchAll(remote)) {
    let value = m[0].replace(/[.,;:!?\]]+$/, '')
    let extra = (value.match(/\)/g)?.length ?? 0) - (value.match(/\(/g)?.length ?? 0)
    while (extra-- > 0 && value.endsWith(')')) value = value.slice(0, -1)
    if (value) yield [m.index, m.index + value.length, value]
  }
}

const node = (start, end, kind, urls, label = '', ref = '') => ({ start, end, kind, urls, label, ref })
function brackets(text, visible, images) {
  const candidates = [], stack = []
  let hasReference = false, pending = 0
  for (const m of visible.matchAll(bracket)) {
    const [token] = m, pos = m.index
    if (token === '[') {
      stack.push(pos)
      if (images && visible[pos - 1] === '!') pending++
    }
    else if (token === ']' && stack.length) {
      const opening = stack.pop(), end = pos + 1, image = visible[opening - 1] === '!'
      if (image !== images) continue
      if (image) pending--
      const parsed = visible[end] === '(' ? inlineEnd(text, end + 1) : null
      if (parsed) {
        if (parsed[1]) candidates.push(node(opening - Number(image), parsed[0], image ? 'image' : 'link',
          [parsed[1]], image ? '' : visible.slice(opening + 1, pos)))
      } else if (image) hasReference = true
    } else if (/^[\r\n]/.test(token)) {
      hasReference ||= pending > 0
      pending = stack.length = 0
    }
  }
  // An ambiguous image opener isn't proof that the URL is plain text.
  return [candidates, hasReference || pending > 0]
}

function* attributes(text, m) {
  for (const attr of text.slice(m.index + m[1].length + 1, m.index + m[0].length - 1).matchAll(attrPattern)) {
    yield [attr[1].toLowerCase(), attr[2] ?? attr[3] ?? attr[4] ?? '']
  }
}

function imageNodes(text) {
  // Images are deliberately independent of the Markdown code mask.
  const [candidates, hasReference] = text.includes('![') ? brackets(text, text, true) : [[], false]
  let styleUntil = 0
  for (const m of text.matchAll(tagPattern)) {
    const tag = m[1].toLowerCase(), urls = [], tagEnd = m.index + m[0].length
    let end = tagEnd
    for (const [name, value] of attributes(text, m)) {
      if (imageAttrs.has(name) || (tag !== 'a' && ['href', 'xlink:href'].includes(name))) urls.push(unescape(value))
      else if (name === 'srcset') for (const entry of unescape(value).matchAll(/(?:^|,)\s*(data:[^\s,]*,[^\s,]*|[^\s,]+)[^,]*/gi)) urls.push(entry[1])
      else if (name === 'style') urls.push(...cssUrls(unescape(value)))
    }
    if (tag === 'style' && m.index >= styleUntil) {
      const close = rawEnd.style.exec(text.slice(tagEnd))
      urls.push(...cssUrls(text.slice(tagEnd, close ? tagEnd + close.index : text.length)))
      end = close ? tagEnd + close.index + close[0].length : text.length
      styleUntil = end
    }
    if (urls.length) candidates.push(node(m.index, end, 'image_html', urls))
  }
  return [candidates, hasReference]
}

function* referenceUrls(text) {
  const raw = view('raw', text)
  let decoded = editsFor(raw, 'escaped', [...text.matchAll(markdownEscape)].map(m => [m.index, m.index + m[0].length, m[1]]))
  decoded = editsFor(decoded, 'html', [...decoded.text.matchAll(entityPattern)].flatMap(m => {
    const value = entityValue(m[0])
    return value === m[0] ? [] : [[m.index, m.index + m[0].length, value]]
  }))
  for (const source of decoded === raw ? [raw] : [raw, decoded]) {
    for (const [start, end, value] of bareSpans(source.text)) yield [...source.span(start, end), value]
  }
}

function* linkNodes(text, imageReference) {
  const ranges = codeRanges(text), parts = []
  let cursor = 0
  for (const [a, b] of ranges) { parts.push(text.slice(cursor, a), text.slice(a, b).replace(/[^\n\r]/g, ' ')); cursor = b }
  const visible = parts.join('') + text.slice(cursor)
  const [candidates] = brackets(text, visible, false)
  for (const m of visible.matchAll(reference)) candidates.push(node(m.index + m[1].length, m.index + m[0].length,
    imageReference ? 'image_ref' : 'link_ref', [m[3]], '', `[${m[2]}]`))
  for (const m of visible.matchAll(tagPattern)) {
    if (m[1].toLowerCase() !== 'a') continue
    const tagEnd = m.index + m[0].length
    let href = ''
    for (const [name, value] of attributes(text, m)) if (name === 'href') href = value
    if (href) {
      const close = /<\/a\s*>/i.exec(visible.slice(tagEnd))
      candidates.push(node(m.index, close ? tagEnd + close.index + close[0].length : tagEnd, 'link', [href],
        close ? text.slice(tagEnd, tagEnd + close.index) : ''))
    }
  }
  for (const m of visible.matchAll(auto)) candidates.push(node(m.index, m.index + m[0].length, 'bare', [m[1]]))
  for (const [start, end, value] of bareSpans(visible)) candidates.push(node(start, end, 'bare', [value]))
  let endStructured = 0, endBare = 0
  for (const entry of candidates.sort((a, b) => a.start - b.start || b.end - a.end)) {
    if (entry.kind === 'bare') {
      if (entry.start < Math.max(endStructured, endBare)) continue
      endBare = entry.end
    } else endStructured = Math.max(endStructured, entry.end)
    yield entry
  }
}

export function* urlNodes(text) {
  const [images, hasReference] = imageNodes(text)
  yield* images
  yield* linkNodes(text, hasReference)
}

function replace(text, edits) {
  const parts = []
  let cursor = 0
  for (const [start, end, value] of edits) { parts.push(text.slice(cursor, start), value); cursor = end }
  return parts.join('') + text.slice(cursor)
}
const hardHits = async (text, store) => (await scan(text, store)).filter(f => f.kind !== 'secret_soft')
const disallowed = (host, settings) => host !== null && !hostAllowed(host, settings.allowed_hosts)
function mergeEdits(edits) {
  const merged = []
  for (const entry of edits.sort((a, b) => a[0] - b[0] || b[1] - a[1])) {
    const prior = merged.at(-1)
    if (prior && entry[0] < prior[1]) prior[1] = Math.max(prior[1], entry[1])
    else merged.push(entry)
  }
  return merged
}

function imageEdits(candidates, settings) {
  const edits = []
  for (const entry of candidates) for (const url of entry.urls) {
    const { value, host } = destination(url, entry.kind === 'image_html')
    const large = /^data:/i.test(value) && bytes(value).length > 8192
    if (!large && !disallowed(host, settings)) continue
    const hint = large ? 'data URL' : host === UNPARSED ? 'unknown host' : host
    edits.push([entry.start, entry.end, `[image removed by Axiom Shield: ${hint}]`])
    break
  }
  return mergeEdits(edits)
}

export async function replyBody(text, settings, store, labelDepth = 0) {
  const findings = await hardHits(text, store), bare = [...bareSpans(text)]
  const bareValues = new Set(bare.map(([, , value]) => value))
  const ranges = findings.map(f => [f.start, f.end, f])
  let [candidates, imageReference] = imageNodes(text)
  for (const entry of [...candidates, ...linkNodes(text, imageReference)]) for (const raw of entry.urls) {
    const { value } = destination(raw, entry.kind === 'image_html')
    if (value && (value !== raw || !bareValues.has(raw))) {
      for (const f of await hardHits(value, store)) ranges.push([entry.start, entry.end, f])
    }
  }
  const merged = []
  for (let [start, end, f] of ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1])) {
    const canary = f.kind.startsWith('canary_')
    let low = 0, high = bare.length
    while (low < high) {
      const mid = (low + high) >>> 1
      if (bare[mid][1] <= start) low = mid + 1
      else high = mid
    }
    for (let i = low; i < bare.length && bare[i][0] < end; i++) {
      const [a, b] = bare[i]; start = Math.min(start, a); end = Math.max(end, b)
    }
    const prior = merged.at(-1)
    if (prior && start < prior[1]) merged[merged.length - 1] = [Math.min(prior[0], start), Math.max(prior[1], end), prior[2] || canary]
    else merged.push([start, end, canary])
  }
  if (merged.length) {
    text = replace(text, merged.map(([a, b, canary]) => [a, b, `[removed by Axiom Shield: ${canary ? 'canary' : 'secret'}]`]))
    const [remaining, remainingReference] = imageNodes(text)
    candidates = remaining
    imageReference ||= remainingReference
  }
  const removedImages = imageEdits(candidates, settings)
  text = replace(text, removedImages)
  const edits = []
  let images = removedImages.length, links = 0
  for (const entry of linkNodes(text, imageReference)) {
    if (edits.length && entry.start < edits.at(-1)[1]) continue
    for (const url of entry.urls) {
      const { host, quiet } = destination(url)
      if (!(disallowed(host, settings) && (imageReference || entry.ref || settings.exit_preset === 'strict' || !quiet))) continue
      const hint = host === UNPARSED ? 'unknown host' : host
      let rewrite
      if (entry.ref) rewrite = `${entry.ref}: #removed-by-axiom-shield`
      else if (entry.kind === 'bare' || !entry.label || labelDepth >= 8) rewrite = `${hint} (link removed)`
      else {
        const nested = await replyBody(unescape(entry.label).replace(/<[^>]*>/g, ''), settings, store, labelDepth + 1)
        images += nested.counts[0]; links += nested.counts[1]
        rewrite = `${nested.text} (link removed: ${hint})`
      }
      edits.push([entry.start, entry.end, rewrite])
      images += Number(entry.kind === 'image_ref'); links += Number(entry.kind !== 'image_ref')
      break
    }
  }
  text = replace(text, edits)
  if (imageReference) {
    const fallback = []
    for (const [start, end, url] of referenceUrls(text)) if (disallowed(destination(url).host, settings)) {
      fallback.push([start, end, '#removed-by-axiom-shield'])
    }
    const neutralized = mergeEdits(fallback)
    text = replace(text, neutralized)
    links += neutralized.length
  }
  return { text, counts: [images, links, merged.length],
    findings: [...new Map(ranges.map(([, , f]) => [JSON.stringify(f), f])).values()] }
}

export function withFooter(text, [images, links, spans]) {
  return images || links || spans ? `${text}\n\n_Axiom Shield changed this reply: ${images} image(s), ${links} link(s), ${spans} canary/secret span(s) removed._` : text
}
async function safeNotice(candidate, store) {
  for (const text of [candidate, '…', '⛔', '·']) if (!(await hardHits(text, store)).length) return text
  return '' // A Claude step can explicitly replace answer/text with an empty string.
}
export async function guardReply(text, settings, store) {
  const result = await replyBody(text, settings, store)
  const changed = result.counts.some(Boolean)
  const final = withFooter(result.text, result.counts)
  return { ...result, text: changed ? await safeNotice(final, store) : final, changed }
}

export function loadExitConfig(options, shared) {
  const result = { ...exitDefaults, allowed_hosts: shared.allowed_hosts, workspace_roots: shared.workspace_roots }
  for (const name of ['exit_preset', 'reply_guard', 'secret_policy', 'alert_command', 'canary_dir', 'allowed_hosts_file']) {
    if (Object.hasOwn(options, name)) result[name] = options[name]
  }
  if (!['quiet', 'strict'].includes(result.exit_preset) || !['hold', 'after', 'off'].includes(result.reply_guard) ||
      !['block', 'ask'].includes(result.secret_policy) || !Array.isArray(result.alert_command) ||
      result.alert_command.some(v => typeof v !== 'string' || !v || v.includes('\0')) ||
      [result.canary_dir, result.allowed_hosts_file].some(v => typeof v !== 'string' || v.includes('\0'))) throw new Error('Invalid exit settings')
  return result
}

export function allowedFromFile(text) {
  if (typeof text !== 'string' || bytes(text).length > LIMIT) throw new Error('Invalid exit allow file')
  return text.split(/\r\n|\r|\n/).map(line => line.split('#', 1)[0].trim()).filter(Boolean).map(line => {
    const host = normalizeHost(line)
    if (host === UNPARSED) throw new Error('Invalid host in exit allow file')
    return host
  })
}

export async function readCanarySet(io, directory) {
  const keyFile = `${directory}/canary.key`, docFile = `${directory}/canaries.json`
  const key = await io.readBytes(keyFile)
  if (key === null) return makeCanarySet(null)
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('Invalid canary key')
  const text = await io.readPrivate(docFile)
  if (text === null) return makeCanarySet(key)
  if (bytes(text).length > LIMIT) throw new Error('Canary store exceeds size limit')
  const doc = JSON.parse(text)
  if (!object(doc) || doc.v !== 1 || !Array.isArray(doc.issued) || !Array.isArray(doc.literals)) throw new Error('Invalid canary store')
  for (const row of doc.issued) if (!object(row) || typeof row.sid !== 'string' || !sidPattern.test(row.sid) || !labelOK(row.label) ||
    typeof row.created !== 'string' || !Array.isArray(row.kinds) || !row.kinds.length || row.kinds.some(k => !['key', 'fact'].includes(k))) throw new Error('Invalid issued canary')
  for (const row of doc.literals) if (!object(row) || !labelOK(row.label) || typeof row.value !== 'string' || [...row.value].length < 12) throw new Error('Invalid literal canary')
  return makeCanarySet(key, doc)
}

// Hold renderer text through the step. A compact match can span newline or
// block boundaries, and references and the single footer need lookahead.
const passthroughKinds = new Set(['engine', 'tool', 'input', 'stop'])
export async function* guardStep(iterator, getState, audit) {
  const queued = [], segments = new Map()
  let result, units = 0, parts = 0, invalid = false, sent = 0
  try {
    for (;;) {
      const next = await iterator.next()
      if (next.done) { result = next.value; break }
      const chunk = next.value
      if (chunk?.kind === 'text' || chunk?.kind === 'thinking') {
        const type = chunk.kind, group = segments.get(type) ?? []
        const field = type === 'thinking' && typeof chunk.thinking === 'string' ? 'thinking' : 'text'
        if (!segments.has(type)) segments.set(type, group)
        const text = chunk[field]
        if (typeof text !== 'string') { invalid = true; continue }
        units += text.length
        if (++parts > 16000 || units > LIMIT) invalid = true
        if (!invalid) {
          let segment = group.at(-1)
          if (!segment || segment.index !== chunk.index) {
            segment = { index: chunk.index, raw: [], cursor: 0, slots: 0, safe: '' }
            group.push(segment)
          }
          segment.raw.push(text)
          segment.slots++
          queued.push({ type, field, chunk, segment, length: text.length })
        }
      } else if (!passthroughKinds.has(chunk?.kind)) {
        invalid = true
      } else if (!segments.size && chunk.kind !== 'stop') {
        yield chunk
      } else {
        if (queued.length >= 16000) invalid = true
        else queued.push({ chunk })
      }
    }
  } catch { invalid = true }
  const findings = []
  let changed = false, answer, store
  try {
    if (invalid) throw new Error('Exit step limit or upstream error')
    if (segments.size || typeof result?.answer === 'string') {
      const current = await getState(), settings = current.settings
      store = current.store
      const cache = new Map()
      const guard = async raw => {
        if (!cache.has(raw)) {
          const rewrite = await guardReply(raw, settings, store)
          findings.push(...rewrite.findings)
          changed ||= rewrite.changed
          cache.set(raw, rewrite.text)
        }
        return cache.get(raw)
      }
      for (const [type, group] of segments) {
        if (!group.length) continue
        const raw = group.map(block => block.raw.join(''))
        if (group.length === 1) group[0].safe = await guard(raw[0])
        else {
          const counts = [0, 0, 0]
          for (let i = 0; i < group.length; i++) {
            const body = await replyBody(raw[i], settings, store)
            group[i].safe = body.text
            findings.push(...body.findings)
            body.counts.forEach((count, pos) => { counts[pos] += count })
          }
          const stitched = group.map(block => block.safe).join('')
          const residual = await replyBody(stitched, settings, store)
          const last = group.at(-1)
          if (residual.counts.some(Boolean)) {
            // Cross-block matches cannot be redistributed through different
            // indices or across tool events without changing host boundaries.
            findings.push(...residual.findings)
            changed = true
            for (const block of group) block.safe = ''
            last.safe = await safeNotice(WITHHELD, store)
          } else if (counts.some(Boolean)) {
            changed = true
            const final = await safeNotice(withFooter(stitched, counts), store)
            if (final.startsWith(stitched)) last.safe += final.slice(stitched.length)
            else {
              for (const block of group) block.safe = ''
              last.safe = final
            }
          }
        }
        if (type === 'text' && result?.answer === raw.join('')) answer = group.map(block => block.safe).join('')
      }
      if (answer === undefined && typeof result?.answer === 'string') answer = await guard(result.answer)
      if (changed) await audit(store, findings)
    }
  } catch {
    try { answer = store ? await safeNotice(WITHHELD, store) : WITHHELD } catch { answer = WITHHELD }
    for (const group of segments.values()) {
      for (const block of group) block.safe = ''
      if (group.length) group[0].safe = answer
    }
  }
  for (const item of queued) {
    if (!item.type) yield item.chunk
    else {
      const segment = item.segment, safe = segment.safe
      const start = segment.cursor
      let end = --segment.slots ? Math.min(start + item.length, safe.length) : safe.length
      // Don't divide a surrogate pair across two renderer events.
      if (end > start && /[\uD800-\uDBFF]/.test(safe[end - 1]) && /[\uDC00-\uDFFF]/.test(safe[end] ?? '')) end--
      segment.cursor = end
      const chunk = { ...item.chunk, [item.field]: safe.slice(start, end) }
      if (item.type === 'thinking' && item.field === 'thinking' && typeof chunk.text === 'string') chunk.text = chunk.thinking
      yield chunk; sent++
    }
  }
  if (!sent && answer === WITHHELD) yield { kind: 'text', index: 0, text: WITHHELD }
  return answer === undefined ? result : { ...result, answer }
}
