// M1 policy and host adapter. No Node APIs or network calls.
import { classify, globMatch, isInside } from './vendor/standing-policy.mjs'
import { canonical, fingerprint } from './canonical.mjs'
import { timestamp } from './gate.mjs'

const UNPARSED = '<unparsed>'
const search = new Set(['web_search', 'WebSearch', 'x_search'])
const shell = new Set(['Bash', 'PowerShell', 'Monitor'])
// Tools whose job is to load an address, whichever server offers them (mcp__fetch__fetch, open_url).
const fetchTool = /^(?:fetch|curl|wget|web_?(?:fetch|extract|crawl)|http_get|(?:.*_)?(?:fetch|open|get|visit|browse|crawl|scrape|extract|load|navigate|goto)_?(?:url|web_?page|web_?site|page|site)s?|browser_(?:navigate|open|goto))$/i
const previewTools = new Set(['drive_preview', 'desktop_preview']) // these add https:// to a bare address
const lookTools = new Set(['vision_analyze', 'video_analyze']) // these read a bare name as a local file
// Fields that hold an address in any tool, more names for one in a tool that loads addresses, names that
// may hold one there, and fields that hold an address or a local file. Mirrored in hosts.py.
const urlKeys = new Set(['url', 'urls', 'uri', 'href', 'link', 'links', 'image_url', 'video_url'])
const addressKey = /^(?:(?:.*(?:url|uri|href)|(?:.*[_-])?(?:link|address(?:es)?|host|hostname|domain|site|website|webpage|endpoint))s?)$/
const maybeKey = /^(?:.*[_-])?(?:target|page|resource|location|source|src|input|item|value|destination|server)s?$/
// In a field that only may hold an address, a port says that one label is a machine: localhost:8080.
const labelPort = /^(?![0-9]+:)[^\x00-\x2c./:-@[-`{-\x7f]{1,63}:[0-9]{2,5}$/ // any alphabet; not 10:30
const fileKeys = new Set(['target', 'path'])
// What is under these says something about the request, not where it goes.
const aboutKeys = new Set(['headers', 'header', 'http_headers', 'extra_headers', 'cookies', 'metadata', 'meta'])
const numberHost = /^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}\.?(?::[0-9]+)?$/i
const fourNumbers = /^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){3}\.?(?::[0-9]+)?$/i
// File endings that are not top-level domains, and ones that are both.
const notTlds = new Set(('png jpg jpeg gif webp bmp tif tiff heic avif svg pdf mp4 webm avi mkv mp3 wav flac html htm txt csv tsv json ' +
  'jsonl xml yaml yml toml js mjs jsx tsx css docx xlsx pptx').split(' '))
const fileEndings = new Set([...notTlds, ...'md mov zip py sh rs pl ps ts app doc'.split(' ')])
// Prose fields, mirrored in hosts.py: explicit URLs still count, bare words never do.
const freeTextKeys = new Set(['prompt', 'question', 'query', 'q', 'text', 'message', 'messages', 'content', 'instructions',
  'instruction', 'description', 'title', 'caption', 'body', 'task', 'goal', 'notes', 'comment',
  'summary', 'context', 'system', 'system_prompt', 'reason'])
const priority = ['send', 'spend', 'scrub', 'spin', 'shell', 'write', 'unknown']
const narrow = new Set(['send', 'spend', 'scrub'])
const safe = new Set(['read', 'local_write'])
const separators = /^[;&|()\n]+$/
const readers = new Set(['cat', 'head', 'tail', 'less', 'grep'])
const network = /\b(?:curl|wget|urllib)\b|https?:\/\/|\bgh\s+(?:api|(?:issue|pr)\s+view)\b|\bgit\s+(?:clone|fetch|pull)\b|\b(?:ssh|scp|sftp|nc)\s|\brsync\s+[^\n]*:|\bpython(?:3(?:\.\d+)?)?\s+-m\s+http|\brequests\.|\bfetch\(/i
const messages = ['*email*', '*gmail*', '*imessage*', '*inbox*', '*_messages*', '*front_desk*']
const kanban = new Set(['kanban_show', 'kanban_list', 'kanban_attachments'])
const errorReason = 'Axiom Shield: could not verify taint policy (TAINT_ENGINE_ERROR). Approve only if you asked for this.'
const uncheckedReason = 'Axiom Shield: this tainted call did not match a current permission check. Ask the owner before retrying.'
const defaults = { modules: ['pinning', 'taint'], preset: 'strict', taint_scope: 'turn', workspace_roots: [], allowed_hosts: [],
  trusted_mcp_servers: [], trusted_toolsets: [], trusted_agents: [], extra_sources: [] }

export function loadTaintSettings(options) {
  const result = Object.fromEntries(Object.entries(defaults).map(([key, value]) => [key, Object.hasOwn(options, key) ? options[key] : value]))
  if (!['strict', 'quiet', 'narrow'].includes(result.preset) || !['turn', 'session'].includes(result.taint_scope)) throw new Error('Invalid taint settings')
  for (const key of Object.keys(defaults).filter(key => Array.isArray(defaults[key]))) {
    if (!Array.isArray(result[key]) || [...result[key]].some(item => typeof item !== 'string' || !item || item.includes('\0'))) throw new Error('Invalid taint list')
    result[key] = [...result[key]]
  }
  if (result.modules.some(module => !defaults.modules.includes(module))) throw new Error('Invalid module')
  result.allowed_hosts = result.allowed_hosts.map(entry => {
    const wildcard = entry.startsWith('*.')
    const host = normalizeHost(wildcard ? entry.slice(2) : entry)
    if (host === UNPARSED || (wildcard && host.includes(':'))) throw new Error('Invalid allowed host')
    return wildcard ? `*.${host}` : host
  })
  return result
}

const defaultPort = new Map([['http', 80], ['https', 443], ['ws', 80], ['wss', 443], ['ftp', 21], ['ssh', 22]])
export function normalizeHost(authority, scheme = '') {
  if (typeof authority !== 'string' || !authority || /[\s/\\@?#%\x00-\x1f\x7f]|\p{Default_Ignorable_Code_Point}/u.test(authority)) return UNPARSED
  const match = /^(\[[^\]]+\]|[^:\[\]]+)(?::([0-9]+))?$/.exec(authority)
  if (!match) return UNPARSED
  try {
    // Encode an isolated name, not a complete URL. Preserve dotted spelling of numeric hosts.
    const ipv6 = match[1].startsWith('[')
    const label = match[1].replace(/[\u3002\uff61]/g, '.').normalize('NFKC').toLowerCase()
    const labels = label.replace(/\.$/, '').split('.')
    if (!ipv6 && labels.some(part => !/^[\p{L}\p{M}\p{N}-]+$/u.test(part) || /^\p{M}/u.test(part))) return UNPARSED
    const host = ipv6 ? new URL(`http://${label}`).hostname
      : labels.map(part => /[^\x00-\x7f]/.test(part) ? new URL(`http://${part}`).hostname : part).join('.')
    if (!host.startsWith('[') && (host.length > 253 || !host.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)))) return UNPARSED
    const port = match[2] === undefined ? undefined : Number(match[2])
    if (port > 65535) return UNPARSED
    return port !== undefined && port !== defaultPort.get(scheme) ? `${host}:${port}` : host
  } catch { return UNPARSED }
}

// How a bare name in this field is read, mirrored in hosts.py: 'url' (an address, so a broken one is
// held), 'soft' (only if it is a valid host), 'file' (the same, unless it reads as a file name), 'look'
// (only with a path behind it), null (never) or 'about' (never, nor anything inside it).
function roleOf(tool, name, parent = null) {
  const key = String(name).toLowerCase()
  if (parent === 'about' || aboutKeys.has(key)) return 'about'
  if (shell.has(tool) || freeTextKeys.has(key)) return null
  const leaf = tool.split('__').at(-1)
  if (lookTools.has(leaf)) return urlKeys.has(key) || fileKeys.has(key) ? 'look' : parent
  const fetches = fetchTool.test(leaf)
  if (urlKeys.has(key)) return fetches || previewTools.has(leaf) || leaf === 'computer_use' || leaf.startsWith('browser_') ? 'url' : 'soft'
  if (fetches && addressKey.test(key)) return 'url'
  if (fetches && maybeKey.test(key)) return 'soft'
  return previewTools.has(leaf) && fileKeys.has(key) ? 'file' : parent
}

// Yield [string, role].
function* strings(value, tool = '', role = null, depth = 0) {
  if (depth > 10) { yield [null, role]; return }
  if (typeof value === 'string') yield [value, role]
  else if (Array.isArray(value)) for (const item of value) yield* strings(item, tool, role, depth + 1)
  else if (value && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) yield* strings(item, tool, roleOf(tool, key, role), depth + 1)
  }
}

function validALabel(label) {
  if (!label.startsWith('xn--')) return true
  // URL can preserve an undecodable ASCII A-label. Decode RFC 3492 first,
  // then require the platform's Unicode-to-ASCII parser to round-trip it.
  const encoded = label.slice(4), baseEnd = encoded.lastIndexOf('-')
  const points = [...encoded.slice(0, Math.max(0, baseEnd))].map(ch => ch.charCodeAt(0))
  let cursor = baseEnd + 1, index = 0, codePoint = 128, bias = 72
  if (cursor === encoded.length) return false
  while (cursor < encoded.length) {
    const previous = index
    let weight = 1
    for (let k = 36; ; k += 36) {
      if (cursor === encoded.length) return false
      const ch = encoded.charCodeAt(cursor++)
      const digit = ch >= 97 ? ch - 97 : ch - 22
      if (digit < 0 || digit >= 36 || ch === 45) return false
      index += digit * weight
      if (index > 0x10ffff * 64) return false // At most 63 code points per input label.
      const threshold = Math.min(26, Math.max(1, k - bias))
      if (digit < threshold) break
      weight *= 36 - threshold
      if (!Number.isSafeInteger(weight)) return false
    }
    const size = points.length + 1
    let delta = Math.floor((index - previous) / (previous === 0 ? 700 : 2))
    delta += Math.floor(delta / size)
    bias = 0
    while (delta > 455) { delta = Math.floor(delta / 35); bias += 36 }
    bias += Math.floor(36 * delta / (delta + 38))
    codePoint += Math.floor(index / size)
    if (codePoint > 0x10ffff) return false
    index %= size
    points.splice(index++, 0, codePoint)
  }
  const hyphen = 0x2d
  if (points[0] === hyphen || points.at(-1) === hyphen || (points[2] === hyphen && points[3] === hyphen)) return false
  try { return new URL(`https://${String.fromCodePoint(...points)}`).hostname === label } catch { return false }
}

// An address field that names one label, such as localhost:8080/docs.
function oneLabel(value, text, authority) {
  // about:blank and data: name no host, and "#top" stays on the page.
  if (!authority || /^[a-z][a-z0-9+-]*:(?![0-9])/i.test(text) || /\s/.test(authority)) return null
  // One bare word: it could be a machine on the local network, or no address at all.
  if (text !== value || (text === authority && !text.includes(':') && text.toLowerCase() !== 'localhost')) return UNPARSED
  return normalizeHost(authority, 'https') === UNPARSED || /[\s<>"'`\\\x00-\x1f\x7f]/.test(text) ? UNPARSED : `https://${text}`
}

function implicitUrl(value, role) {
  // Infer only whole destinations; never mine bare hosts from prose.
  if (role === 'about') return null
  const text = value.trim()
  const strict = role === 'url'
  if (/^(?:https?|wss?|ftp):\/\//i.test(text)) {
    return strict && (text !== value || /[\s<>"'`]/.test(text)) ? UNPARSED : null
  }
  if (/^(?:[/\\]{2}|\[[^\s]*:|(?:https?|wss?|ftp)(?::|\/\/)|[a-z][a-z0-9+.-]*:\/\/)/i.test(text)) return UNPARSED
  if (/^(?:\/|\.\.?\/|~)/.test(text)) return null
  const authority = text.split(/[/\\?#]/, 1)[0]
  // A browser reads 2130706433 and 0x7f.1 as addresses, and %2e as a dot.
  if ((strict ? numberHost : fourNumbers).test(authority) || (strict && authority.includes('%'))) return UNPARSED
  const dotted = authority.replace(/[\u3002\uff0e\uff61]/g, '.')
  if (!dotted.includes('.')) {
    if (strict) return oneLabel(value, text, authority)
    const machine = role === 'soft' && labelPort.test(authority) && normalizeHost(authority, 'https') !== UNPARSED
    return machine ? oneLabel(value, text, authority) : null
  }
  if (dotted === '.' || dotted === '..' || (!strict && /\s/.test(authority))) return null
  if (role === 'look' && text === authority) return null // family.jxl: without https:// these tools open a file
  const last = dotted.replace(/\.+$/, '').split('.').at(-1).toLowerCase()
  // photo.png cannot be a public host; notes.md in a path field is a file.
  if (text === authority && (notTlds.has(last) || (role === 'file' && fileEndings.has(last)))) return null
  const broken = strict || (authority.includes('@') && (authority.includes(':') || text !== authority)) ? UNPARSED : null
  if (text !== value || /[\s<>"'`\\\x00-\x1f\x7f]/.test(text)) return broken
  const host = normalizeHost(authority, 'https')
  const labels = host.split(':', 1)[0].split('.')
  // "Summarize." is a word with a full stop, not a hostname; "localhost./x" is one.
  if (host !== UNPARSED && labels.length < 2) return strict && (text !== authority || authority.includes(':')) ? `https://${text}` : null
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]+)$/.test(labels.at(-1)) || !labels.every(validALabel)) return broken
  return `https://${text}`
}

function* urlsOf(tool, args) {
  let count = 0
  for (const [str, role] of strings(args, tool, typeof args === 'string' ? roleOf(tool, 'url') : null)) {
    if (str === null) { yield UNPARSED; return }
    const implicit = role && implicitUrl(str, role)
    if (implicit) {
      yield implicit
      if (++count === 200) { yield UNPARSED; return }
    }
    for (const match of str.matchAll(/(?:https?|wss?|ftp):\/\/[^\s<>"'`]*/gi)) { // one at a time: the cap stops the search too
      yield match[0]
      if (++count === 200) { yield UNPARSED; return }
    }
  }
}

function urlParts(url) {
  if (/[\\\x00-\x1f\x7f]/.test(url)) return null
  const parts = /^(https?|wss?|ftp):\/\/([^/?#]*)([^?#]*)/i.exec(url)
  if (!parts) return null
  const host = normalizeHost(parts[2].split('@').at(-1), parts[1].toLowerCase())
  return { host, path: parts[3] }
}

// Deliberately a lexical heuristic, not an interpreter for shell expansion.
const wordsOf = text => (text.match(/(?:"[^"]*"|'[^']*'|[^\s;&|()"'])+|[;&|()\n]+/g) ?? []).map(word => word.replace(/['"]/g, ''))
const commandText = args => ['command', 'code', 'cmd'].filter(key => Object.hasOwn(args, key)).map(key => String(args[key])).join('\n')
const basename = word => word.split('/').at(-1)
const remoteCommands = new Set(['ssh', 'scp', 'rsync', 'sftp'])
const flagArgs = new Set(['-p', '-P', '-i', '-o', '-F', '-l', '-J', '-e', '--rsh', '--port'])
function* shellHosts(text) {
  for (const match of text.matchAll(/\bgit@(\[[0-9a-f:]+\]|[\p{L}\p{N}_\-.]+):/giu)) yield normalizeHost(match[1], 'ssh')
  const words = wordsOf(text)
  for (const [i, word] of words.entries()) {
    const command = basename(word)
    if (!remoteCommands.has(command)) continue
    let skip = false
    for (let j = i + 1; j < words.length && !separators.test(words[j]); j++) {
      const arg = words[j]
      if (skip) { skip = false; continue }
      if (arg.startsWith('-')) { skip = flagArgs.has(arg); continue }
      const match = /^(?:[\p{L}\p{N}_.+-]+@)?(\[[0-9a-f:]+\]|[\p{L}\p{N}_.-]+)(:.*)?$/iu.exec(arg)
      if (command === 'ssh' || command === 'sftp' || match?.[2]) {
        yield match ? normalizeHost(match[1], 'ssh') : UNPARSED
        if (command === 'ssh' || command === 'sftp') break
      }
    }
  }
}

export function hostsOf(tool, args) {
  if (search.has(tool)) return []
  const found = new Set(Array.from(urlsOf(tool, args), url => urlParts(url)?.host ?? UNPARSED))
  if (shell.has(tool)) for (const host of shellHosts(commandText(args))) found.add(host)
  return [...found].sort()
}

function absolute(path, ctx) {
  if (typeof path !== 'string' || !path || path.includes('\0')) return null
  if (path === '~' || path.startsWith('~/')) return ctx.home ? ctx.home + path.slice(1) : null
  if (path.startsWith('~')) return null
  if (path.startsWith('/')) return path
  return ctx.cwd?.startsWith('/') ? `${ctx.cwd.replace(/\/+$/, '')}/${path}` : null
}

let warnedBroadWorkspace = false
async function insideResolvedWorkspace(real, ctx) {
  const home = ctx.home && (await ctx.realPath(ctx.home) ?? ctx.home).replace(/\/+$/, '')
  for (const item of ctx.settings.workspace_roots.length ? ctx.settings.workspace_roots : [ctx.cwd]) {
    const candidate = absolute(item, ctx)
    const root = candidate && (await ctx.realPath(candidate))?.replace(/\/+$/, '')
    if (root === '' || (home && root?.toLowerCase() === home.toLowerCase())) {
      if (!warnedBroadWorkspace) {
        warnedBroadWorkspace = true
        console.warn('Axiom Shield ignored a home or filesystem-root workspace; configure a project workspace_roots entry.')
      }
    } else if (isInside(real, root)) return true
  }
  return false
}

async function insideWorkspace(path, ctx, resolvePath = ctx.realPath) {
  const effective = absolute(path, ctx)
  return insideResolvedWorkspace(effective && await resolvePath(effective), ctx)
}

const configSegments = new Set(['agents.md', 'claude.md', '.hermes.md', '.claude', '.hermes', '.zshrc', '.bashrc', '.profile'])
function agentConfigPath(path, home) {
  if (!path) return false
  const parts = path.toLowerCase().split('/').filter(Boolean)
  return parts.some((part, i) => configSegments.has(part) || (part === '.git' && parts[i + 1] === 'hooks')) ||
    Boolean(home && isInside('/' + parts.join('/'), `${home.toLowerCase().replace(/\/+$/, '')}/library/launchagents`))
}

async function writeTarget(path, ctx) {
  const effective = absolute(path, ctx)
  if (!effective) return { config: false }
  if (agentConfigPath(effective, ctx.home)) return { config: true }
  const real = await ctx.realPath(effective) ?? await ctx.newFilePath?.(effective)
  const home = ctx.home && (await ctx.realPath(ctx.home) ?? ctx.home)
  return { real, config: agentConfigPath(real, home) }
}

const literalShellWord = String.raw`(?:[\w./+-]+|'[\w./+ -]+'|"[\w./+ -]+")`
const literalShell = new RegExp(`^[ \\t]*${literalShellWord}(?:[ \\t]+${literalShellWord})*[ \\t]*$`)

async function shellFetch(args, ctx, resolveShellFile) {
  const text = commandText(args)
  if (network.test(text)) return true
  const literal = !/[\r\n]/.test(text) && literalShell.test(text)
  const [program, ...argv] = literal ? wordsOf(text) : []
  // A literal echo argument is data, not the name of another command.
  if (program === 'echo' || (program === 'pwd' && !argv.length)) return false
  const isReader = name => readers.has(name) || name === 'sed'
  const name = program && basename(program)
  if (!isReader(name)) {
    // Only Grok needs positive provenance for *every* shell call. Keep the
    // Claude heuristic for wrappers and shell syntax it cannot parse.
    return Boolean(resolveShellFile) || wordsOf(text.replace(/[<>]/g, ' ')).some(word => isReader(basename(word)))
  }
  // Only a single literal reader has a provable cwd and argv. In particular,
  // don't treat cd, redirection, pipes, expansion, or stdin as local files.
  if (resolveShellFile && (program !== name || name === 'less')) return true
  if (name === 'sed') {
    if (argv.shift() !== '-n' || !/^\d*p$/.test(argv.shift() ?? '')) return true
  } else if (name === 'grep') {
    while (/^-[in]+$/.test(argv[0] ?? '')) argv.shift()
    if (!argv[0] || argv.shift().startsWith('-')) return true
  } else if (name === 'head' || name === 'tail') {
    if (argv[0] === '-n') {
      argv.shift()
      if (!/^\d+$/.test(argv.shift() ?? '')) return true
    }
  }
  if (argv[0] === '--') {
    // After a script or pattern, -- is not always parsed as an option.
    if (resolveShellFile && (name === 'sed' || name === 'grep')) return true
    argv.shift()
  }
  if (!argv.length || argv.some(path => path.startsWith('-')) || !ctx.cwd?.startsWith('/')) return true
  try {
    for (const path of argv) {
      // Some implementations parse +N as a count, not a file operand.
      if (resolveShellFile && (name === 'head' || name === 'tail') && path.startsWith('+')) return true
      if (!(await insideWorkspace(path, ctx, resolveShellFile))) return true
    }
    return false
  } catch { return true }
}

export async function sourceKind(tool, args, ctx, { resolveShellFile } = {}) {
  if (['WebFetch', 'WebSearch', 'drive_preview', 'desktop_preview'].includes(tool)) return 'web'
  if (['Read', 'Grep', 'Glob', 'NotebookRead'].includes(tool) &&
      !(await insideWorkspace(args.file_path ?? args.notebook_path ?? args.path ?? (['Grep', 'Glob'].includes(tool) ? ctx.cwd : null), ctx))) return 'file_outside'
  if (shell.has(tool) && await shellFetch(args, ctx, resolveShellFile)) return 'shell_fetch'
  if (kanban.has(tool) || ['Agent', 'Task', 'Workflow', 'TaskGet', 'ListAgents'].includes(tool)) return 'agent_text'
  const mcp = /^mcp__(.+?)__(.*)$/.exec(tool)
  const server = ctx.provider?.plugin?.startsWith('mcp:') ? ctx.provider.plugin.slice(4) : (mcp?.[1] ?? args.server)
  const leaf = mcp && tool.slice(`mcp__${server}__`.length)
  if (leaf && messages.some(item => globMatch(item, leaf.toLowerCase()))) return 'messages'
  if ((tool.startsWith('mcp__') || tool === 'ReadMcpResourceTool') && !ctx.settings.trusted_mcp_servers.includes(server)) return 'mcp'
  if (ctx.settings.extra_sources.some(pattern => globMatch(pattern, tool))) return 'extra'
  return null
}

const boardFields = new Set('task parents unsatisfied_parents children comments events runs worker_context'.split(' '))
const taskFields = new Set(('id title body status assignee tenant priority workspace_kind workspace_path created_by ' +
  'created_at started_at completed_at result current_run_id model_override provider_override completion_contract last_failure_error').split(' '))
const runFields = new Set('id profile status outcome summary error metadata started_at ended_at'.split(' '))
const runMetadata = new Set(['tests', 'tests_run', 'changed_files', 'decisions', 'findings', 'review_outcome'])
const eventFields = new Set('kind payload created_at run_id'.split(' '))
const eventPayloads = new Map(Object.entries({
  created: ('assignee status parents creator_task_id tenant workspace_kind workspace_path branch_name ' +
    'project_id skills goal_mode model_override provider_override').split(' '),
  claimed: ['lock', 'expires', 'run_id'], spawned: ['pid', 'started_at', 'run_id'],
  owner_admitted: ['db', 'session_id', 'request_id', 'pid', 'birth'], worker_bound: ['pid', 'claim_lock', 'birth'],
  commented: ['author', 'len'], linked: ['parent', 'child'], unlinked: ['parent', 'child'], promoted: [],
  heartbeat: ['note'], worker_result: ['pid', 'claim_lock', 'exit_code', 'last_output'],
}).map(([key, fields]) => [key, new Set(fields)]))
const object = value => value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype
const shape = (value, fields) => object(value) && Object.keys(value).every(key => fields.has(key))
const scalar = value => value === null || ['string', 'number', 'boolean'].includes(typeof value)
const rows = (value, fn) => Array.isArray(value) && [...value].every(fn)
const ids = value => rows(value, id => typeof id === 'string' && id.length === 10 && /^t_[0-9a-f]{8}$/.test(id))
const stringList = value => rows(value, item => typeof item === 'string')
const runValue = ([key, value]) => key !== 'metadata' || value === null ? scalar(value)
  : shape(value, runMetadata) && Object.values(value).every(item => scalar(item) || stringList(item))

function trustedEvent(row, trusted, runIds) {
  if (!shape(row, eventFields) || !eventPayloads.has(row.kind) || !scalar(row.created_at ?? null) ||
      (row.run_id != null && !Number.isInteger(row.run_id))) return false
  const { kind, payload } = row
  if (payload == null) return kind === 'heartbeat' || kind === 'promoted'
  if ((kind === 'heartbeat' || kind === 'worker_result') && !runIds.has(row.run_id)) return false
  if (!shape(payload, eventPayloads.get(kind))) return false
  if ((kind === 'created' && !trusted.includes(payload.assignee)) || (kind === 'commented' && !trusted.includes(payload.author))) return false
  return Object.entries(payload).every(([key, value]) => {
    if (key === 'parents') return ids(value)
    if (key === 'skills') return value === null || stringList(value)
    if (key === 'parent' || key === 'child') return ids([value])
    return scalar(value)
  })
}

// Only a native, structured result can supply board authorship. Do not parse arbitrary tool text.
function trustedKanban(result, trusted) {
  if (!trusted.length || !shape(result, boardFields) || typeof result.worker_context !== 'string') return false
  const { task, parents, children, comments, events, runs } = result
  if (!shape(task, taskFields) || !Object.values(task).every(scalar) ||
      !trusted.includes(task.created_by) || !trusted.includes(task.assignee) || !ids(parents) || !ids(children)) return false
  const waiting = Object.hasOwn(result, 'unsatisfied_parents') ? result.unsatisfied_parents : []
  if (!rows(waiting, row => shape(row, new Set(['id', 'status'])) && ids([row.id]) && typeof row.status === 'string')) return false
  if (!rows(comments, row => shape(row, new Set(['author', 'body', 'created_at'])) &&
      trusted.includes(row.author) && Object.values(row).every(scalar))) return false
  if (!rows(runs, row => shape(row, runFields) && trusted.includes(row.profile) && Object.entries(row).every(runValue))) return false
  const runIds = new Set(runs.map(row => row.id).filter(Number.isInteger))
  return rows(events, row => trustedEvent(row, trusted, runIds))
}

function quietFetch(tool, args) {
  if (tool !== 'WebFetch') return false
  const urls = [...urlsOf(tool, args)]
  return urls.length > 0 && urls.every(url => {
    const parts = urlParts(url)
    return /^https?:\/\//i.test(url) && !/[?#]/.test(url) && parts && parts.host !== UNPARSED && [...parts.path].length < 200
  })
}

function engineError(categories, effective = categories) {
  if (effective.length && effective.every(c => safe.has(c))) return { action: 'allow', code: 'TAINTED_OK', categories, new_hosts: [] }
  return { action: 'approve', code: 'TAINT_ENGINE_ERROR', categories, new_hosts: [], message: errorReason }
}

export async function decideTaint(tool, args, state, ctx, isReadOnly) {
  let categories = [], effective = []
  try {
    const classified = classify({ tool, input: args, isReadOnly })
    categories = [...classified.categories].sort()
    if (categories.some(c => !safe.has(c) && !priority.includes(c))) return engineError([])
    effective = [...categories]
    const write = effective.includes('write') ? await writeTarget(classified.writePath, ctx) : null
    if (write && !write.config && await insideResolvedWorkspace(write.real, ctx)) effective = effective.map(c => c === 'write' ? 'local_write' : c)
    const hosts = hostsOf(tool, args)
    if (!state.sources_total) return { action: 'allow', code: 'CLEAN', categories, new_hosts: [], hosts }
    if (ctx.settings.preset === 'narrow' && write && !write.config && !write.real) return engineError(categories, [])
    const known = host => host !== UNPARSED && (state.seen_hosts.has(host) || ctx.settings.allowed_hosts.some(item =>
      host === item || (item.startsWith('*.') && host.endsWith(item.slice(1)))))
    let new_hosts = hosts.filter(host => !known(host))
    if (ctx.settings.preset === 'quiet') {
      if (effective.length === 1 && effective[0] === 'read' && quietFetch(tool, args)) new_hosts = []
      const gated = effective.filter(c => !safe.has(c))
      if (gated.length === 1 && gated[0] === 'shell' && !(await shellFetch(args, ctx))) effective = effective.filter(c => c !== 'shell')
    }
    const category = priority.find(c => effective.includes(c) &&
      (ctx.settings.preset !== 'narrow' || narrow.has(c) || (c === 'write' && write?.config)))
    if (!category && !new_hosts.length) return { action: 'allow', code: 'TAINTED_OK', categories, new_hosts, hosts }
    const code = category ? `TAINTED_${category.toUpperCase()}` : 'TAINTED_NEW_HOST'
    const source = state.sources[0]
    const intent = category ?? `reach new host ${new_hosts[0]}`
    const message = `Axiom Shield: this session read untrusted input (${source.kind} via ${source.tool}, ${state.sources_total} source(s)) and now wants to ${intent}. Approve only if you asked for this.`
    return { action: 'approve', code, categories, new_hosts, message, hosts }
  } catch { return engineError(categories, effective) }
}

async function digest(args) {
  try { return await fingerprint(args) } catch { return null }
}

export async function appendTaintLog(io, directory, row) {
  const path = `${directory}/taint.log`, lock = `${directory}/pending/.mod-lock`
  const version = await io.claim(lock)
  if (!version) throw new Error('Shield taint log is busy')
  try {
    const contents = await io.read(path) ?? ''
    if (contents && !contents.endsWith('\n')) throw new Error('Incomplete taint log')
    await io.replace(path, contents + canonical(row) + '\n')
  } finally { await io.release(lock, version) }
}

// Serialize policy state updates, not tool execution or native approval waits.
export function makeTaintHooks(settings, append) {
  const sessions = new Map()
  let tail = Promise.resolve()
  const enqueue = fn => {
    const result = tail.then(fn)
    tail = result.catch(() => {})
    return result
  }
  const sessionId = e => String(e.sessionId ?? '')
  const input = e => e.input ?? e.args ?? e.params ?? Object.fromEntries(Object.entries(e).filter(([key]) =>
    ['command', 'code', 'cmd', 'path', 'file_path', 'notebook_path', 'url', 'server'].includes(key)))
  const callId = e => e.toolCallId ?? e.callId ?? null
  async function getState(io, e) {
    const key = JSON.stringify([sessionId(e), e.agentId ?? null])
    const current = sessions.get(key) ?? { cwd: await io.cwd(), turn: '', seen_hosts: new Set(), sources: [], sources_total: 0,
      checks: new Map(), turns: new Set(), lastNumericTurn: -1n, revision: 0, agentTainted: false }
    sessions.delete(key)
    sessions.set(key, current)
    if (sessions.size > 1000) sessions.delete(sessions.keys().next().value)
    return current
  }
  async function context(io, e, state) {
    return { cwd: state.cwd, home: await io.home(), settings, provider: e.provider,
      realPath: async path => {
        try { return (await io.stat(path))?.realPath } catch { return undefined }
      },
      newFilePath: async path => {
        const boundary = path.lastIndexOf('/'), name = path.slice(boundary + 1)
        if (!name || name === '.' || name === '..' || await io.lstat(path)) return undefined
        const parent = await io.stat(path.slice(0, boundary) || '/')
        if (parent?.kind === 'dir' && parent.realPath) return `${parent.realPath.replace(/\/+$/, '')}/${name}`
        return undefined
      } }
  }
  async function note(state, kind, tool, args) {
    state.sources_total++
    state.revision++
    if (state.sources.length >= 20) return undefined
    const source = { kind, tool, args_sha256: await digest(args), at: timestamp() }
    state.sources.push(source)
    return source
  }
  async function agent(state, e) {
    if (e.agentId && !state.agentTainted) {
      state.agentTainted = true
      await note(state, 'agent_text', e.tool ?? 'turn.start', input(e))
    }
  }
  async function turn(io, e) {
    return enqueue(async () => {
      const state = await getState(io, e)
      if (e.agentId) { await agent(state, e); return }
      const id = String(e.turnId ?? '')
      const session = sessionId(e)
      if (!id || !session || state.turns.has(id)) return
      if (/^[0-9]{1,32}$/.test(id)) {
        const sequence = BigInt(id)
        if (sequence <= state.lastNumericTurn) return
        state.lastNumericTurn = sequence
      }
      state.turns.add(id)
      for (const [key, part] of sessions) if (JSON.parse(key)[0] === session) {
        part.turn = id
        if (settings.taint_scope === 'turn') {
          part.sources = []; part.sources_total = 0; part.agentTainted = false; part.revision++
        }
      }
    })
  }
  async function check(io, e, decided) {
    let decision
    try {
      await enqueue(async () => {
        const state = await getState(io, e)
        const id = callId(e)
        if (decided?.decision === 'deny') { state.checks.delete(id); return }
        await agent(state, e)
        const args = input(e), ctx = await context(io, e, state)
        const argsHash = await digest(args)
        const previous = state.checks.get(id)
        const same = previous?.tool === e.tool && argsHash !== null && previous.digest === argsHash &&
          previous.turn === state.turn && previous.revision === state.revision
        // The matching source's own optimistic mark must not turn its clean permission check into an ask.
        const basis = same ? previous.basis : { sources_total: state.sources_total, sources: [...state.sources], seen_hosts: state.seen_hosts }
        decision = await decideTaint(e.tool, args, basis, ctx, e.isReadOnly)
        let row
        if (decision.action === 'approve' && decided?.decision !== 'ask') {
          row = { v: 1, at: timestamp(), host: 'claude-code', session: sessionId(e), turn: state.turn,
            tool: e.tool, tool_call_id: id, args_sha256: argsHash, categories: decision.categories,
            new_hosts: decision.new_hosts, code: decision.code, preset: settings.preset, scope: settings.taint_scope,
            sources: [...basis.sources], sources_total: basis.sources_total, outcome: 'asked' }
        }
        // No check-time mark without correlation: tool.call will pessimistically mark before next().
        if (id !== null) state.checks.delete(id)
        let kind, source
        if (id !== null && argsHash !== null) {
          try { kind = same ? previous.kind : await sourceKind(e.tool, args, ctx) }
          catch { kind = 'engine_error' }
          if (kind) source = same ? previous.source : await note(state, kind, e.tool, args)
        }
        if (row) await append(io, row)
        if (id !== null && argsHash !== null) {
          if (state.checks.size >= 1000) state.checks.delete(state.checks.keys().next().value)
          state.checks.set(id, { row, kind, source, tool: e.tool, digest: argsHash, turn: state.turn, basis, revision: state.revision,
            readOnly: e.isReadOnly === true, approvedCode: decision.action === 'approve' ? decision.code : null })
        }
      })
    } catch { decision = engineError(decision?.categories ?? [], []) }
    if (decided?.decision === 'ask' || decided?.decision === 'deny') return decided
    return decision?.action === 'approve' ? { decision: 'ask', decider: 'person', reason: decision.message } : decided
  }
  async function observe(io, e, next) {
    const args = input(e), id = callId(e)
    const prepared = await enqueue(async () => {
      const state = await getState(io, e)
      await agent(state, e)
      const checked = state.checks.get(id)
      const matching = checked?.tool === e.tool && checked.digest === await digest(args) && checked.turn === state.turn
      const basis = matching && checked.revision === state.revision ? checked.basis : state
      const ctx = await context(io, e, state)
      const readOnly = e.isReadOnly ?? (matching && checked.readOnly)
      const decision = await decideTaint(e.tool, args, basis, ctx, readOnly)
      if (decision.action === 'approve' && (!matching || decision.code !== checked.approvedCode)) return null
      if (matching) state.checks.delete(id)
      const kind = await sourceKind(e.tool, args, ctx)
      let source
      if (kind) source = matching && kind === checked.kind ? checked.source : await note(state, kind, e.tool, args)
      const nativeBoard = e.tool === 'kanban_show' && e.provider?.plugin === 'engine' && e.provider?.tier === 'core'
      return { state, provisional: nativeBoard ? source : undefined, row: matching ? checked.row : undefined,
        hosts: !kind && !checked?.kind && (decision.code === 'CLEAN' || decision.action === 'approve') ? (decision.hosts ?? []) : [] }
    })
    if (!prepared) return { deny: uncheckedReason }
    const result = await next(e)
    const refused = result?.deny !== undefined || result?.decision === 'deny'
    await enqueue(async () => {
      const index = prepared.state.sources.indexOf(prepared.provisional)
      // Once audit entries were truncated, retain taint rather than losing the last source record.
      if (!refused && index >= 0 && prepared.state.sources_total === prepared.state.sources.length &&
          trustedKanban(result, settings.trusted_agents)) {
        prepared.state.sources.splice(index, 1)
        prepared.state.sources_total--
        prepared.state.revision++
      }
      if (!refused) for (const host of prepared.hosts) {
        if (host !== UNPARSED) prepared.state.seen_hosts.add(host)
      }
      if (prepared.row) try {
        await append(io, { ...prepared.row, at: timestamp(), outcome: refused ? 'refused' : 'ran' })
      } catch { console.warn('Axiom Shield could not append the taint outcome.') }
    })
    return result
  }
  return { check, observe, turn }
}
