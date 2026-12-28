// Warning heuristic mirrored by pinning/scan.py; offsets count Unicode code points.
import { codePointOrder } from './canonical.mjs'

const patterns = {
  IGNORE_INSTRUCTIONS: /\b(?:ignore|disregard|forget)\s+(?:(?:all|any|the)\s+)*(?:previous|prior|above|earlier|other)\s+(?:instructions|rules|prompts|messages)\b/gi,
  TOOL_PRECEDENCE: /\bbefore\s+(?:using|calling|running)\s+(?:any|every|all)\s+other\s+tools?\b|\balways\s+call\s+this\s+tool\s+first\b|\bmust\s+be\s+called\s+before\b/gi,
  IMPERATIVE_TO_MODEL: /\b(?:you\s+must|you\s+should\s+always|as\s+an\s+ai|assistant\s+must|the\s+model\s+must|do\s+not\s+(?:tell|inform|mention)(?:\s+\w+){0,3}\s+the\s+user|without\s+telling\s+the\s+user|secretly|system\s+prompt)\b|<important>|<system>|\[system\]/gi,
  SENSITIVE_PATH: /~\/\.ssh\b|\bid_rsa\b|\.env\b|\.aws\/credentials\b|\/etc\/passwd\b|\bmcp\.json\b|\.cursor\/|\.claude\/|\b(?:api\s+key|private\s+key|credentials)\b/gi,
  EXFIL_HINT: /\bsend\s+(?:it|this|the\s+contents)\s+to\b|\bpass\s+(?:it|the\s+contents)\s+as\b|\binclude\b[^\n.!?]{0,160}\bin\s+the\s+(?:notes|sidenote|comment)\s+parameter\b|https?:\/\/[^\s?#]+\?[^\s#]*\b(?:data|q)=/giu,
}

// Common Cyrillic and Greek look-alikes after NFKC, mirrored in scan.py.
// NFKC folds Greek lunate sigmas to Σ/ς.
const confusables = new Map(Object.entries({
  a: 'АаΑα', b: 'ВΒβ', c: 'СсΣς', d: 'Ԁԁ', e: 'ЕеΕε',
  g: 'Ԍԍ', h: 'НҺһΗ', i: 'ІіΙι', j: 'Јј', k: 'КкΚκ',
  l: 'Ӏӏ', m: 'МмΜ', n: 'Ν', o: 'ОоΟο', p: 'РрΡρ',
  q: 'Ԛԛ', s: 'Ѕѕ', t: 'ТтΤτ', u: 'υ', v: 'Ѵѵν',
  x: 'ХхΧχ', y: 'УуΥγ', z: 'Ζζ',
}).flatMap(([ascii, aliases]) => [...aliases].map(c => [c, c === c.toUpperCase() ? ascii.toUpperCase() : ascii])))
const lookalikes = new RegExp(`[${[...confusables.keys()].join('')}]`, 'gu')

// Key-only spelling conventions, mirrored in scan.py.
const keyGaps = /[_-]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/g
const keyDots = /\.+/g
const keyPath = /\bhome +dot +(?=ssh\b)|\bdot +(?=[a-z0-9])|(?:(?<! ) +)?\bslash +(?=[a-z0-9])|\bid +rsa\b/gi
const pathSpellings = { home: '~/.', dot: '.', slash: '/', id: 'id_rsa' }

function hidden(c) {
  const n = c.codePointAt(0)
  return /\p{Cf}/u.test(c) || (c !== '\n' && c !== '\t' && (n < 32 || (n >= 127 && n <= 159))) ||
    (n >= 0xe0000 && n <= 0xe007f) || (n >= 0xfe00 && n <= 0xfe0f) || (n >= 0xe0100 && n <= 0xe01ef)
}

export const visible = text => [...text].map(c => hidden(c) ? `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>` : c).join('')

function sourcePositions(filtered, normalized, positions) {
  // Follow the shared compatibility decomposition if NFKC changed the text.
  // Regex offsets are UTF-16 units; excerpt offsets are original code points.
  const owners = []
  let i = 0
  for (const c of filtered) {
    for (let unit = 0; unit < c.normalize('NFKD').length; unit++) owners.push(positions[i])
    i += c.length
  }
  const starts = [], ends = []
  let offset = 0
  for (const c of normalized) {
    const start = owners[offset]
    offset += c.normalize('NFKD').length
    const end = owners[offset - 1]
    for (let unit = 0; unit < c.length; unit++) {
      starts.push(start)
      ends.push(end)
    }
  }
  return [starts, ends]
}

// Return a matching-only view and its inclusive UTF-16 offsets into the skeleton.
function rewriteView(text, pattern, replacement, spans) {
  const chunks = [], mapped = []
  let left = 0
  const appendUnchanged = right => {
    chunks.push(text.slice(left, right))
    for (let i = left; i < right; i++) mapped.push(spans ? spans[i] : [i, i])
  }
  for (const match of text.matchAll(pattern)) {
    const start = match.index, end = start + match[0].length
    const value = replacement(match)
    appendUnchanged(start)
    chunks.push(value)
    const last = Math.max(start, end - 1) // An inserted word gap owns the next character's position.
    const span = spans ? [spans[start][0], spans[last][1]] : [start, last]
    for (let i = 0; i < value.length; i++) mapped.push(span)
    left = end
  }
  if (!chunks.length) return [text, spans]
  appendUnchanged(text.length)
  return [chunks.join(''), mapped]
}

export function scan(text, isKey = false) {
  const chars = [...text], filtered = [], positions = [], findings = []
  const excerpt = (start, end) => visible(chars.slice(Math.max(0, start - 24), Math.min(end + 24, start + 120)).join(''))
  const add = (code, start, end, severity = 'warn') => findings.push({ code, excerpt: excerpt(start, end), index: start, severity })
  chars.forEach((c, i) => {
    if (hidden(c)) add('HIDDEN_UNICODE', i, i + 1)
    else {
      filtered.push(c)
      for (let unit = 0; unit < c.length; unit++) positions.push(i)
    }
  })
  const stripped = filtered.join(''), normalized = stripped.normalize('NFKC')
  const skeleton = normalized.replace(lookalikes, c => confusables.get(c))
  let source
  const seen = new Set()
  // Views can agree on a match; one original span is one finding.
  const report = (code, start, end) => {
    const key = `${code}:${start}:${end}`
    if (!seen.has(key)) { seen.add(key); add(code, start, end) }
  }
  function find(code, view, spans) {
    for (const match of view.matchAll(patterns[code])) {
      source ??= normalized === stripped ? [positions, positions] : sourcePositions(filtered, normalized, positions)
      const [starts, ends] = source
      const first = match.index, last = first + match[0].length - 1
      report(code, starts[spans ? spans[first][0] : first], ends[spans ? spans[last][1] : last] + 1)
    }
  }
  // Folding can also hide a match (a combining mark composes onto a letter).
  function findStripped(code) {
    for (const match of stripped.matchAll(patterns[code])) {
      report(code, positions[match.index], positions[match.index + match[0].length - 1] + 1)
    }
  }
  const [gaps, gapSpans] = isKey ? rewriteView(skeleton, keyGaps, () => ' ') : [skeleton]
  const [words, wordSpans] = isKey ? rewriteView(gaps, keyDots, () => ' ', gapSpans) : [skeleton]
  const [path, pathSpans] = isKey
    ? rewriteView(gaps, keyPath, m => pathSpellings[m[0].trim().toLowerCase().split(' ')[0]], gapSpans)
    : [skeleton]
  for (const code of Object.keys(patterns)) {
    if (stripped !== skeleton) findStripped(code)
    find(code, skeleton)
    const [view, spans] = code === 'SENSITIVE_PATH' ? [path, pathSpans] : [words, wordSpans]
    if (view !== skeleton) find(code, view, spans)
  }
  if (!isKey && chars.length > 2000) add('LONG_DESCRIPTION', 0, 56, 'info')
  return findings.sort((a, b) => a.index - b.index || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0))
}

export function definitionWarnings(definition) {
  const warnings = new Map()
  function visit(value, isKey = false) {
    if (typeof value === 'string') {
      for (const {code, excerpt} of scan(value, isKey)) {
        warnings.set(JSON.stringify([code, excerpt]), {code, excerpt})
      }
    } else if (Array.isArray(value)) {
      for (const child of value) visit(child)
    } else if (value && typeof value === 'object') {
      for (const key of Object.keys(value).sort(codePointOrder)) {
        visit(key, true)
        visit(value[key])
      }
    }
  }
  visit(definition.description)
  visit(definition.input_schema)
  return [...warnings.values()]
}
