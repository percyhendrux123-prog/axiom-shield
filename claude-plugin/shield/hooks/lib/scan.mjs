// Warning heuristic mirrored by pinning/scan.py; offsets count Unicode code points.
import { codePointOrder } from './canonical.mjs'

const patterns = {
  IGNORE_INSTRUCTIONS: /\b(?:ignore|disregard|forget)\s+(?:(?:all|any|the)\s+)*(?:previous|prior|above|earlier|other)\s+(?:instructions|rules|prompts|messages)\b/gi,
  TOOL_PRECEDENCE: /\bbefore\s+(?:using|calling|running)\s+(?:any|every|all)\s+other\s+tools?\b|\balways\s+call\s+this\s+tool\s+first\b|\bmust\s+be\s+called\s+before\b/gi,
  IMPERATIVE_TO_MODEL: /\b(?:you\s+must|you\s+should\s+always|as\s+an\s+ai|assistant\s+must|the\s+model\s+must|do\s+not\s+(?:tell|inform|mention)(?:\s+\w+){0,3}\s+the\s+user|without\s+telling\s+the\s+user|secretly|system\s+prompt)\b|<important>|<system>|\[system\]/gi,
  SENSITIVE_PATH: /~\/\.ssh\b|\bid_rsa\b|\.env\b|\.aws\/credentials\b|\/etc\/passwd\b|\bmcp\.json\b|\.cursor\/|\.claude\/|\b(?:api\s+key|private\s+key|credentials)\b/gi,
  EXFIL_HINT: /\bsend\s+(?:it|this|the\s+contents)\s+to\b|\bpass\s+(?:it|the\s+contents)\s+as\b|\binclude\b[^\n.!?]{0,160}\bin\s+the\s+(?:notes|sidenote|comment)\s+parameter\b|https?:\/\/[^\s?#]+\?[^\s#]*\b(?:data|q)=/gi,
}

function hidden(c) {
  const n = c.codePointAt(0)
  return /\p{Cf}/u.test(c) || (c !== '\n' && c !== '\t' && (n < 32 || (n >= 127 && n <= 159))) ||
    (n >= 0xe0000 && n <= 0xe007f) || (n >= 0xfe00 && n <= 0xfe0f) || (n >= 0xe0100 && n <= 0xe01ef)
}

export const visible = text => [...text].map(c => hidden(c) ? `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>` : c).join('')

export function scan(text) {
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
  const clean = filtered.join('')
  for (const [code, pattern] of Object.entries(patterns)) {
    for (const match of clean.matchAll(pattern)) add(code, positions[match.index], positions[match.index + match[0].length - 1] + 1)
  }
  if (chars.length > 2000) add('LONG_DESCRIPTION', 0, 56, 'info')
  return findings.sort((a, b) => a.index - b.index || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0))
}

export function definitionWarnings(definition) {
  const warnings = new Map()
  function visit(value) {
    if (typeof value === 'string') {
      for (const {code, excerpt} of scan(value)) warnings.set(JSON.stringify([code, excerpt]), {code, excerpt})
    } else if (Array.isArray(value)) {
      for (const child of value) visit(child)
    } else if (value && typeof value === 'object') {
      for (const key of Object.keys(value).sort(codePointOrder)) visit(value[key])
    }
  }
  visit(definition.description)
  visit(definition.input_schema)
  return [...warnings.values()]
}
