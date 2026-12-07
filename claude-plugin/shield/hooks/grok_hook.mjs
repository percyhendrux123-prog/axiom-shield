#!/usr/bin/env node
// Grok's blocking tool seam only. Do not emulate the Claude mod's approval or reply hooks.
import { constants as F } from 'node:fs'
import { lstat, mkdir, open, realpath } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { isAbsolute, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { decideExit, loadExitConfig, readCanarySet } from './lib/exit.mjs'
import { decideTaint, loadTaintSettings, sourceKind } from './lib/taint.mjs'

const partial = 'Axiom Shield: could not safely evaluate the Grok tool call. Blocked.'
const protectedState = 'Axiom Shield: access to its owner-only store is blocked.'
const settings = loadTaintSettings({ modules: ['taint'], preset: 'strict', taint_scope: 'session' })
const exit = loadExitConfig({ reply_guard: 'off', secret_policy: 'block' }, settings)
const aliases = new Map([
  ['bash', 'Bash'], ['run_terminal_cmd', 'Bash'], ['run_terminal_command', 'Bash'], ['Bash', 'Bash'],
  ['read_file', 'Read'], ['Read', 'Read'], ['grep', 'Grep'], ['grep_search', 'Grep'], ['list_dir', 'Glob'],
  ['web_search', 'WebSearch'], ['web_fetch', 'WebFetch'],
])
const shellKeys = new Set(['command', 'description', 'timeout', 'timeout_ms', 'is_background', 'run_in_background', 'dangerouslyDisableSandbox'])
const readPaths = ['target_file', 'file_path', 'path']
const readKeys = new Set([...readPaths, 'offset', 'limit', 'pages', 'format'])
const grepKeys = new Set(['pattern', 'path', 'glob', 'output_mode', '-A', '-B', '-C', '-i', 'type', 'head_limit', 'offset'])
const MAX = 4 * 1024 * 1024
const object = value => value !== null && Object.getPrototypeOf(value) === Object.prototype
const text = value => typeof value === 'string' && value.trim() && !value.includes('\0')
const inside = (path, dir) => path === dir || path.startsWith(dir + sep)
const compare = (a, b) => JSON.stringify(a) === JSON.stringify(b)

async function maybe(fn, path) {
  try { return await fn(path) } catch (err) { if (err.code !== 'ENOENT') throw err; return null }
}

async function privateRead(path, limit) {
  const file = await maybe(p => open(p, F.O_RDONLY | F.O_NOFOLLOW | F.O_NONBLOCK), path)
  if (file === null) return null
  try {
    const info = await file.stat()
    if (!info.isFile() || info.uid !== process.getuid() || (info.mode & 0o077) || info.size > limit) throw new Error('unsafe private state')
    const buf = Buffer.alloc(limit + 1)
    let size = 0
    while (size < buf.length) {
      const { bytesRead } = await file.read(buf, size, buf.length - size)
      if (!bytesRead) return buf.subarray(0, size)
      size += bytesRead
    }
    throw new Error('oversized private state')
  } finally { await file.close() }
}

async function privateDir(path) {
  try { await mkdir(path, { mode: 0o700 }) } catch (err) { if (err.code !== 'EEXIST') throw err }
  const info = await lstat(path)
  if (!info.isDirectory() || info.uid !== process.getuid() || (info.mode & 0o022)) throw new Error('unsafe plugin directory')
}

function translate(name, args) {
  const mapped = aliases.get(name)
  if (!mapped) {
    if (/^(?:mcp__)?[A-Za-z0-9_-]+__[A-Za-z0-9_-]+$/.test(name)) return name.startsWith('mcp__') ? name : 'mcp__' + name
    throw new Error('unknown Grok tool')
  }
  if (mapped === 'Bash' && (!text(args.command) || !Object.keys(args).every(k => shellKeys.has(k)) ||
      ['timeout', 'timeout_ms'].some(k => Object.hasOwn(args, k) && (!Number.isInteger(args[k]) || args[k] <= 0)) ||
      ['is_background', 'run_in_background', 'dangerouslyDisableSandbox'].some(k => Object.hasOwn(args, k) && args[k] !== false))) throw new Error('unknown shell arguments')
  if (mapped === 'Read' && (!Object.keys(args).every(k => readKeys.has(k)) ||
      readPaths.filter(k => Object.hasOwn(args, k)).length !== 1 || !text(args.target_file ?? args.file_path ?? args.path))) throw new Error('unknown read arguments')
  if (mapped === 'Grep' && (!Object.keys(args).every(k => grepKeys.has(k)) || !text(args.pattern))) throw new Error('unknown search arguments')
  if (mapped === 'Glob' && (Object.keys(args).length !== 1 || !text(args.target_directory))) throw new Error('unknown directory arguments')
  if (mapped === 'WebFetch' && (Object.keys(args).length !== 1 || !text(args.url))) throw new Error('missing URL')
  if (mapped === 'WebSearch' && (!Object.keys(args).every(k => ['query', 'allowed_domains'].includes(k)) || !text(args.query))) throw new Error('missing query')
  return mapped
}

async function check(event) {
  const root = process.env.GROK_PLUGIN_ROOT || process.env.CLAUDE_PLUGIN_ROOT
  if (!root || await realpath(root) !== await realpath(fileURLToPath(new URL('../', import.meta.url)))) throw new Error('wrong plugin root')
  if (!object(event) || !['pre_tool_use', 'PreToolUse'].includes(event.hookEventName) ||
      !['pre_tool_use', 'PreToolUse'].includes(event.hook_event_name ?? event.hookEventName) ||
      (Object.hasOwn(event, 'toolInputTruncated') && event.toolInputTruncated !== false)) throw new Error('wrong hook envelope')
  for (const [camel, snake] of [['toolName', 'tool_name'], ['toolInput', 'tool_input'], ['sessionId', 'session_id']]) {
    if (Object.hasOwn(event, snake) && !compare(event[camel], event[snake])) throw new Error('conflicting aliases')
  }
  const { toolName, toolInput: args, sessionId } = event
  if (!text(toolName) || toolName.length > 160 || !text(sessionId) || sessionId.length > 160 || !object(args)) throw new Error('invalid tool envelope')
  const tool = translate(toolName, args)
  const rawData = process.env.GROK_PLUGIN_DATA || process.env.CLAUDE_PLUGIN_DATA
  const override = process.env.AXIOM_SHIELD_CANARY_DIR
  const cwd = event.cwd ?? event.workspaceRoot
  if (!rawData || !isAbsolute(rawData) || !text(cwd) || !isAbsolute(cwd) || (override && !isAbsolute(override))) throw new Error('missing plugin location')
  await mkdir(rawData, { recursive: true, mode: 0o700 })
  await privateDir(rawData)
  const data = await realpath(rawData)
  const canary = override ? await realpath(override) : data
  if (override) await privateDir(override)
  const state = join(data, 'grok-taint')
  await privateDir(state)
  const marker = join(state, createHash('sha256').update(sessionId).digest('hex'))
  const serialize = JSON.stringify(args)
  if (/(?:canary\.key|canaries\.json|grok-taint|axiom.shield.*canary)/i.test(serialize) ||
      [rawData, data, canary].some(p => serialize.includes(p))) return protectedState
  const expand = p => p.startsWith('~/') && process.env.HOME ? join(process.env.HOME, p.slice(2)) : resolve(cwd, p)
  if (['Read', 'Grep', 'Glob'].includes(tool)) {
    const target = args.target_file ?? args.file_path ?? args.path ?? args.target_directory ?? '.'
    if (!text(target)) throw new Error('unknown path')
    const effective = expand(target), real = await maybe(realpath, effective)
    if ([effective, real].some(p => p && [data, canary].some(d => inside(p, d) || (tool !== 'Read' && inside(d, p))))) return protectedState
    // Supply the normalized read path to M1 without replacing raw fields for M2.
    args.path = target
  }
  const ctx = { settings, cwd, home: process.env.HOME, realPath: p => maybe(realpath, p) }
  const store = await readCanarySet({ readBytes: p => privateRead(p, 32),
    readPrivate: async p => (await privateRead(p, 1024 * 1024))?.toString('utf8') ?? null }, canary)
  const result = await decideExit(tool, args, exit, store, { native: !tool.startsWith('mcp__') })
  if (result.action !== 'allow' || result.code === 'EXIT_ENGINE_ERROR') return partial

  const prior = await privateRead(marker, 1)
  if (prior !== null && !prior.equals(Buffer.from('1'))) throw new Error('invalid taint state')
  const taint = await decideTaint(tool, args, { sources_total: prior ? 1 : 0,
    sources: [{ kind: 'observed source', tool: 'Grok' }], seen_hosts: new Set() }, ctx)
  if (taint.action !== 'allow') return 'Axiom Shield: untrusted input or an uncertain policy decision requires owner review outside Grok.'
  // Reserve before a source can dispatch: failed fetches may over-taint, but a
  // missing, late or crashed PostToolUse can never silently clear this session.
  if (prior === null && await sourceKind(tool, args, ctx)) {
    await privateDir(state)
    try {
      const fd = await open(marker, F.O_WRONLY | F.O_CREAT | F.O_EXCL | F.O_NOFOLLOW, 0o600)
      try { await fd.writeFile('1'); await fd.sync() } finally { await fd.close() }
    } catch (err) {
      if (err.code !== 'EEXIST' || !(await privateRead(marker, 1))?.equals(Buffer.from('1'))) throw err
    }
  }
  return null
}

try {
  const chunks = []
  let size = 0
  for await (const chunk of process.stdin) {
    if ((size += chunk.length) > MAX) throw new Error('oversized payload')
    chunks.push(chunk)
  }
  const event = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)))
  const reason = await check(event)
  if (reason) { console.log(JSON.stringify({ decision: 'deny', reason })); process.exitCode = 2 }
} catch {
  console.log(JSON.stringify({ decision: 'deny', reason: partial }))
  process.exitCode = 2
}
