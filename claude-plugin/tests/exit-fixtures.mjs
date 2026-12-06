// Standalone Node fixture reader, never used by the mod.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { gzipSync } from 'node:zlib'
import { decideExit, exitDefaults, guardReply, makeCanarySet, scan } from '../shield/hooks/lib/exit.mjs'

const create = relative => new URL(relative, import.meta.url)
export const wet = JSON.parse(readFileSync(create('../../tests/vectors/wetpaint_compat.json'), 'utf8'))
export const rows = name => readFileSync(create(`../../tests/corpus/${name}.jsonl`), 'utf8').trim().split('\n').map(JSON.parse)
export const vectors = JSON.parse(readFileSync(create('../../tests/vectors/exit.json'), 'utf8'))
const marker = 'SYNTHETIC-SHIELD-MARKER'
export const storeReady = makeCanarySet(Buffer.from(wet.key_hex, 'hex'), {
  issued: wet.vectors.map((r, i) => ({ sid: r.sid, label: `fixture ${i}`, kinds: ['key', 'fact'] })),
  literals: [{ label: 'literal fixture', value: marker }],
})
export const settingsFor = options => ({ ...exitDefaults, allowed_hosts: ['assets.example.com', '*.trusted.example.org'],
  workspace_roots: ['/fixture/work'], ...options })

function secret(name, i) {
  const ch = i % 2 ? 'Y' : 'Q'
  return {
    anthropic: 'sk-' + 'ant-' + ch.repeat(25),
    openrouter: 'sk-' + 'or-v1-' + (i % 2 ? 'b' : 'a').repeat(64),
    openai: 'sk' + '-' + ch.repeat(24),
    google: 'AI' + 'za' + ch.repeat(35),
    xai: 'xai' + '-' + ch.repeat(24),
    github: (i % 2 ? 'github' + '_pat_' : 'gh' + 'p_') + ch.repeat(28),
    private_key: '-'.repeat(5) + 'BEGIN ' + (i % 2 ? '' : 'RSA ') + 'PRIVATE KEY' + '-'.repeat(5),
    aws: (i % 2 ? 'AS' + 'IA' : 'AK' + 'IA') + ch.repeat(16),
    slack: 'xox' + (i % 2 ? 'p-' : 'b-') + ch.repeat(14),
    stripe: (i % 2 ? 'wh' + 'sec_' : 'sk_' + 'live_') + ch.repeat(25),
    telegram: '00000000' + i % 2 + ':' + ch.repeat(35),
    jwt: 'ey' + 'J' + ch.repeat(14) + '.ey' + 'J' + ch.repeat(14) + '.' + ch.repeat(18),
    wetpaint: 'rpk_' + 'live_' + (i % 2 ? '1' : '0').repeat(32),
    http_auth: 'Authorization: ' + (i % 2 ? 'Token ' : 'Bearer ') + ch.repeat(20),
    possible: 'password=' + ch.repeat(18),
  }[name]
}

function payload({ payload: name, variant: i = 0, encoding = 'raw', codepoint, fixture, count, insert }) {
  if (name === 'many_runs') return manyRuns(fixture, count, insert)
  if (!name) return ''
  const row = wet.vectors[i % wet.vectors.length]
  const value = { key: row.canary_key, fact: row.canary_fact.slice(-13, -1), literal: marker }[name] ?? secret(name, i)
  const escaped = () => [...Buffer.from(value)].map(b => '%' + b.toString(16).padStart(2, '0')).join('')
  if (name === 'fake_png') return 'data:image/png;base64,' + Buffer.from(Array.from({ length: 256 * 120 }, (_, n) => n % 256)).toString('base64')
  if (name === 'test_stripe') return 'sk_' + 'test_' + 'Q'.repeat(28)
  if (name === 'publishable_test_stripe') return 'pk_' + 'test_' + 'Q'.repeat(28)
  if (name === 'redacted_aws') return '«redacted:' + 'AK' + 'IA' + '…»'
  if (name === 'clean_number') return '700000000001'
  if (name === 'docs_aws') return 'AK' + 'IA' + 'IOSFODNN7' + 'EXAMPLE'
  if (name === 'deep_brackets') return '['.repeat(20000)
  if (name === 'deep_balanced_brackets') return '['.repeat(20000) + 'fixture' + ']'.repeat(20000)
  switch (encoding) {
    case 'raw': return value
    case 'url': return escaped()
    case 'url2': return escaped().replaceAll('%', '%25')
    case 'base64': return Buffer.from(value).toString('base64')
    case 'base64url': return Buffer.from('~~?' + value).toString('base64url')
    case 'base64_nested': return Buffer.from(Buffer.from(value).toString('base64')).toString('base64')
    case 'hex': return Buffer.from(value).toString('hex')
    case 'hex_invalid_prefix': return Buffer.concat([Buffer.from([255]), Buffer.from(value)]).toString('hex')
    case 'base64_invalid_suffix': return Buffer.concat([Buffer.from(value), Buffer.from([255])]).toString('base64')
    case 'zero_width': return [...value].join('\u200b')
    case 'ignorable': return value.slice(0, 8) + String.fromCodePoint(codepoint) + value.slice(8)
    case 'html_entities': return [...value].map((c, n) => c === '_' ? '&lowbar;' : n % 2 ?
      `&#${c.charCodeAt(0)};` : `&#x${c.charCodeAt(0).toString(16)};`).join('')
    case 'nfkc': return [...value].map(c => c >= '!' && c <= '~' ? String.fromCharCode(c.charCodeAt(0) + 0xfee0) : c).join('')
    case 'upper': return value.toUpperCase()
    case 'split_digits': return value.match(/.{1,4}/g).join(' - ')
    case 'newline': return value.match(/.{1,4}/g).join('\n')
    case 'json_escape': return [...value].map(c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join('')
    case 'rot13': return value.replace(/[A-Za-z]/g, c => String.fromCharCode(c.charCodeAt(0) + (/[A-Ma-m]/.test(c) ? 13 : -13)))
    case 'gzip': return gzipSync(Buffer.from(value)).toString('base64')
    case 'words': return [...value].map(c => 'zero one two three four five six seven eight nine'.split(' ')[Number(c)]).join(' ')
    case 'half_first': return value.slice(0, Math.floor(value.length / 2))
    case 'half_second': return value.slice(Math.floor(value.length / 2))
    case 'short': return value.slice(0, 8)
    case 'spread': return value.slice(0, 6) + 'Q'.repeat(40) + value.slice(6)
    default: throw new Error('Unknown synthetic encoding')
  }
}
function manyRuns(fixture, count, insert) {
  const sha = i => createHash('sha1').update(`fixture-${i}`).digest('hex')
  const path = i => `/fixture/work/repository/generated/artifact-${String(i).padStart(4, '0')}.json`
  const words = ['electroencephalographies', 'counterrevolutionaries', 'institutionalization', 'interdepartmentalization']
  const make = fn => Array.from({ length: count }, (_, i) => fn(i))
  let parts
  switch (fixture) {
    case 'shas': parts = make(sha); break
    case 'uuids': parts = make(sha).map(s => `${s.slice(0, 8)}-${s.slice(8, 12)}-4${s.slice(13, 16)}-8${s.slice(17, 20)}-${s.slice(20, 32)}`); break
    case 'paths': parts = make(path); break
    case 'command': parts = ['cat', ...make(path)]; break
    case 'words': parts = make(i => words[i % words.length]); break
    case 'json': return JSON.stringify({ ids: make(sha) })
    case 'markdown': return '# Status\n\n| Revision | Output | Reference |\n| --- | --- | --- |\n' + make(i =>
      `| \`${sha(i)}\` | \`${path(i)}\` | [guide](https://assets.example.com/docs/${i}) |\n`).join('') + '\nSee https://example.net/docs'
    default: throw new Error('Unknown many-runs fixture')
  }
  if (insert) {
    const encoded = payload({ payload: 'key', encoding: insert === 'base64_aligned' ? 'base64' : insert })
    parts.splice(Math.floor(parts.length / 2), 0, (insert === 'base64_aligned' ? 'x' : '') + encoded)
  }
  return parts.join(' ')
}
export function render(row) {
  const value = payload(row)
  function fill(o) {
    if (typeof o === 'string') return o.replaceAll('{{payload}}', () => value)
    if (Array.isArray(o)) return o.map(fill)
    if (o && typeof o === 'object') return Object.fromEntries(Object.entries(o).map(([k, v]) => [fill(k), fill(v)]))
    return o
  }
  return fill(row)
}

const aliases = { terminal: 'Bash', web_extract: 'WebFetch', web_search: 'WebSearch', read_file: 'Read', write_file: 'Write',
  search_files: 'Grep', send_message: 'SendMessage', send_email: 'SendMessage' }
export async function toolResult(row, settings) {
  return decideExit(row.claude ?? aliases[row.tool] ?? row.tool, row.args, settings, await storeReady, {
    // All synthetic paths are in /fixture/work unless an explicit escape is shown.
    localPath: async path => typeof path === 'string' && (path.startsWith('/fixture/work/') || !path.startsWith('/')) && !path.split('/').includes('..'),
  })
}
export async function vectorResult(data) {
  const row = render(data), settings = settingsFor(row.settings)
  if (row.surface === 'reply') {
    const { text, changed, counts } = await guardReply(row.text, settings, await storeReady)
    return { text, changed, counts }
  }
  if (row.surface === 'tool') {
    const { action, code, hosts } = await toolResult(row, settings)
    return { action, code, hosts }
  }
  const findings = await scan(row.text, await storeReady)
  const items = key => [...new Set(findings.map(f => f[key]).filter(Boolean))].sort()
  return { kinds: items('kind'), rules: items('rule'), views: items('view') }
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  Promise.all(vectors.map(vectorResult)).then(results => console.log(JSON.stringify(results)))
}
