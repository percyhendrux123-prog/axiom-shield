import { strict as assert } from 'node:assert'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { register } from '../shield/hooks/register.js'
import { decideTaint, hostsOf, loadTaintSettings, sourceKind } from '../shield/hooks/lib/taint.mjs'

const pinDir = '/fixture/pins'
const logPath = `${pinDir}/taint.log`
const secret = 'FIXTURE_RAW_VALUE'

function fixture(options = {}) {
  const files = new Map(), hooks = new Map(), catches = new Map(), versions = new Map()
  let version = 0
  register((event, ...args) => {
    hooks.set(event, args.at(-1)); return { catch(handler) { catches.set(event, handler) } }
  }, { pin_dir: pinDir, ...options })
  const $ = {
    env: { get: key => key === 'HOME' ? '/fixture' : undefined },
    session: { cwd: () => '/fixture/work' },
    tool: { list: () => [] },
    command: { register() {} },
    ui: { invalidate() {} },
    fs: {
      exists: async path => files.has(path),
      stat: async (path, init) => {
        assert.equal(typeof init?.resolve, 'boolean')
        if (path === pinDir || path === '/fixture/work') return { kind: 'dir', realPath: path }
        if (path === '/fixture/work/dangling' && !init.resolve) return { kind: 'link', isLink: true, realPath: path }
        if (path === '/fixture/work/config-link') return { kind: 'file', realPath: '/fixture/work/AGENTS.md', isLink: true }
        if (path === '/fixture/work/link') return { kind: 'file', realPath: '/fixture/outside', isLink: true }
        if (path === '/fixture/work/notes' || path === '/fixture/outside' || files.has(path)) return { kind: 'file', realPath: path }
        throw new Error('fs.stat failed: ENOENT')
      },
      read: path => files.get(path),
      write: async (path, contents, { ifVersion }) => {
        if ((versions.get(path) ?? 0) !== ifVersion) return { isSet: false }
        files.set(path, contents); versions.set(path, ++version)
        return { isSet: true, version }
      },
      remove: async (path, { ifVersion }) => {
        if (versions.get(path) !== ifVersion) return { isDeleted: false }
        versions.delete(path); files.delete(path); return { isDeleted: true }
      },
      rename: async (from, to) => {
        files.set(to, files.get(from)); files.delete(from)
        versions.delete(from); versions.set(to, ++version)
      },
    },
  }
  return { $, hooks, catches, files,
    call: (event, result = { text: secret }) => hooks.get('tool.call')($, event, async () => result),
    check: (event, decided = { decision: 'allow', decider: 'default' }) => hooks.get('tool.check')($, event, async () => decided),
    turn: event => hooks.get('turn.start')($, event, e => e),
  }
}

const bash = { tool: 'Bash', input: { command: 'ls' }, sessionId: 'fixture' }
const web = { tool: 'WebFetch', input: { url: `https://example.com/path?note=${secret}` }, sessionId: 'fixture' }

test('a source completion does not learn its host', async () => {
  const f = fixture()
  const first = { ...web, input: { url: 'https://example.net/fixture/first' }, toolCallId: 'first' }
  assert.equal((await f.check(first)).decision, 'allow')
  await f.call(first, { text: 'fixture' })
  const second = { ...first, input: { url: 'https://example.net/fixture/second' }, toolCallId: 'second' }
  assert.equal((await f.check(second)).decision, 'ask')
  assert.equal(JSON.parse(f.files.get(logPath)).code, 'TAINTED_NEW_HOST')
})

test('mod observes the web result, asks a person for Bash, and logs audit and outcome', async () => {
  const f = fixture()
  const unchanged = { decision: 'allow', decider: 'default' }
  assert.equal(await f.check(bash, unchanged), unchanged)
  assert.deepEqual(await f.call(web), { text: secret })
  const event = { ...bash, input: { command: `ls ${secret}` }, toolCallId: 'fixture-call' }
  const decision = await f.check(event)
  assert.equal(decision.decision, 'ask')
  assert.equal(decision.decider, 'person')
  assert.match(decision.reason, /web via WebFetch/)
  const denied = { decision: 'deny', reason: 'existing' }
  const ask = { decision: 'ask', reason: 'existing' }
  assert.equal(await f.check({ ...event, toolCallId: 'already-denied' }, denied), denied)
  assert.equal(await f.check({ ...event, toolCallId: 'already-asked' }, ask), ask)
  await f.call(event, { deny: 'fixture' })
  const raw = f.files.get(logPath)
  assert.ok(!raw.includes(secret))
  const rows = raw.trim().split('\n').map(JSON.parse)
  assert.deepEqual(rows.map(r => r.outcome), ['asked', 'refused'])
  assert.ok(rows.every(r => r.tool_call_id === 'fixture-call'))
  assert.match(rows[0].sources[0].args_sha256, /^sha256:[0-9a-f]{64}$/)
  await f.turn({ sessionId: 'fixture', turnId: '2' })
  assert.equal(await f.check(bash, unchanged), unchanged)
})

test('Claude echo cat leaves the next permission check unchanged', async () => {
  const f = fixture()
  const echo = { ...bash, input: { command: 'echo cat' }, toolCallId: 'echo' }
  assert.equal((await f.check(echo)).decision, 'allow')
  assert.deepEqual(await f.call(echo, { text: 'cat' }), { text: 'cat' })
  const pwd = { ...bash, input: { command: 'pwd' }, toolCallId: 'pwd' }
  assert.equal((await f.check(pwd)).decision, 'allow')
})

test('scope session, isolation, and a source in flight before a parallel check', async () => {
  const f = fixture({ taint_scope: 'session' })
  let started, release
  const entered = new Promise(resolve => { started = resolve })
  const barrier = new Promise(resolve => { release = resolve })
  const observer = f.hooks.get('tool.call')(f.$, web, async () => { started(); return barrier })
  await entered
  assert.equal((await f.check(bash)).decision, 'ask')
  release({})
  await observer
  await f.turn({ sessionId: 'fixture', turnId: '2' })
  assert.equal((await f.check(bash)).decision, 'ask')
  assert.equal((await f.check({ ...bash, sessionId: 'other' })).decision, 'allow')
})

test('source seen at permission check, and a clean check cannot authorize later tainted dispatch', async () => {
  const f = fixture()
  const shell = { ...bash, toolCallId: 'shell-prechecked' }
  const source = { ...web, toolCallId: 'web-prechecked' }
  assert.equal((await f.check(shell)).decision, 'allow')
  assert.equal((await f.check(source)).decision, 'allow')
  assert.equal((await f.check({ ...shell, toolCallId: 'shell-after-source' })).decision, 'ask')
  assert.ok((await f.call(shell)).deny)
  assert.deepEqual(await f.call(source), { text: secret })
})

test('a checked call cannot lend its approval to changed arguments or a second dispatch', async () => {
  const f = fixture()
  await f.call(web)
  const event = { ...bash, toolCallId: 'approved-bash' }
  assert.equal((await f.check(event)).decision, 'ask')
  assert.ok((await f.call({ ...event, input: { command: 'git push' } })).deny)
  assert.deepEqual(await f.call(event), { text: secret })
  assert.ok((await f.call(event)).deny)
})

test('a matching dispatch can use read-only provenance supplied at check time', async () => {
  const f = fixture()
  await f.call(web)
  const event = { ...bash, toolCallId: 'read-only-bash' }
  assert.equal((await f.check({ ...event, isReadOnly: true })).decision, 'allow')
  assert.ok((await f.call({ ...event, isReadOnly: false })).deny)
  assert.deepEqual(await f.call(event), { text: secret })
})

test('delayed and identity-less turn events cannot clear active taint', async () => {
  const f = fixture()
  await f.turn({ sessionId: 'fixture', turnId: 'first' })
  await f.turn({ sessionId: 'fixture', turnId: 'second' })
  await f.call(web)
  await f.turn({ sessionId: 'fixture', turnId: 'first' })
  assert.equal((await f.check(bash)).decision, 'ask')
  await f.call({ ...web, sessionId: undefined })
  await f.turn({ turnId: 'fixture' })
  assert.equal((await f.check({ ...bash, sessionId: undefined })).decision, 'ask')
})

test('an unseen older numeric turn does not clear taint', async () => {
  const f = fixture()
  await f.turn({ sessionId: 'fixture', turnId: '2' })
  await f.call(web)
  await f.turn({ sessionId: 'fixture', turnId: '1' })
  assert.equal((await f.check(bash)).decision, 'ask')
})

test('dispatch reclassifies a checked read after its realpath changes', async () => {
  const f = fixture()
  const read = { tool: 'Read', input: { file_path: 'notes' }, sessionId: 'fixture', toolCallId: 'fixture-read' }
  assert.equal((await f.check(read)).decision, 'allow')
  const stat = f.$.fs.stat
  f.$.fs.stat = (path, init) => path === '/fixture/work/notes' ? { realPath: '/fixture/outside' } : stat(path, init)
  await f.call(read)
  assert.equal((await f.check(bash)).decision, 'ask')
})

test('sub-agent identity taints its own actions, Agent result also taints the parent', async () => {
  const f = fixture()
  assert.equal((await f.check({ ...bash, agentId: 'child' })).decision, 'ask')
  assert.equal((await f.check(bash)).decision, 'allow')
  await f.call({ tool: 'Agent', input: { prompt: 'fixture' }, sessionId: 'fixture' })
  assert.equal((await f.check(bash)).decision, 'ask')
})

test('engine failure holds consequential calls and does not overwrite deny', async () => {
  const f = fixture({ modules: ['pinning', 'taint'] }) // Exercise the M1 error, not M2's earlier fail-closed block.
  await f.call(web)
  const broken = {}
  Object.defineProperty(broken, 'command', { get() { throw new Error('fixture'); } })
  let response = await f.check({ ...bash, input: broken })
  assert.deepEqual([response.decision, response.decider], ['ask', 'person'])
  assert.match(response.reason, /TAINT_ENGINE_ERROR/)
  response = await f.check({ ...bash, tool: 'Read', input: broken })
  assert.equal(response.decision, 'allow')
  const denied = { decision: 'deny', reason: 'existing' }
  assert.equal(await f.check({ ...bash, input: broken }, denied), denied)
})

test('tool.check registers a fail-closed catch that preserves a downstream deny', async () => {
  const f = fixture({ modules: ['pinning', 'taint'] }) // M1's independent boundary contract.
  const rows = JSON.parse(readFileSync(new URL('../../tests/vectors/taint.json', import.meta.url), 'utf8'))
  const row = rows.find(row => row.name === 'hook-boundary-error')
  const event = { ...bash, tool: row.claude.tool, input: row.claude.args }
  const catcher = f.catches.get('tool.check')
  assert.equal(typeof catcher, 'function')
  const failure = Object.assign(async () => { throw new Error('Fixture') }, { called: true })
  const result = await catcher(f.$, event, failure)
  assert.equal(result.decision === 'ask' ? 'approve' : result.decision, row.hook_error_action)
  assert.equal(result.decider, 'person')
  const denied = { decision: 'deny', reason: 'existing' }
  assert.equal(await catcher(f.$, event, Object.assign(async () => denied, { called: true })), denied)
})

test('narrow still asks when the hook cannot establish its session', async () => {
  const f = fixture({ preset: 'narrow' })
  f.$.session.cwd = () => { throw new Error('Fixture') }
  assert.equal((await f.check(bash)).decision, 'ask')
})

test('pin store protection remains first even when only taint is enabled', async () => {
  const f = fixture({ modules: ['taint'] })
  await f.call(web)
  const event = { ...bash, input: { command: `ls ${pinDir}` } }
  assert.match((await f.call(event)).deny, /pin store/)
  assert.equal((await f.check(event)).decision, 'deny')
  assert.ok(!f.files.has(logPath))
})

test('every shared vector matches the same decision and provenance on both hosts', async () => {
  const rows = JSON.parse(readFileSync(new URL('../../tests/vectors/taint.json', import.meta.url), 'utf8'))
  assert.ok(rows.length >= 60)
  assert.equal(new Set(rows.map(row => row.name)).size, rows.length)
  for (const row of rows) {
    const { tool, args, isReadOnly } = row.claude
    const ctx = { settings: loadTaintSettings(row.settings ?? {}), cwd: row.cwd ?? '/fixture/work', home: '/fixture',
      realPath: path => path.startsWith('/') ? new URL(path, 'https://example.com').pathname : undefined }
    const state = { seen_hosts: new Set(row.seen_hosts), sources_total: row.tainted === false ? 0 : 1,
      sources: [{ kind: 'web', tool: 'WebSearch' }] }
    const { categories, new_hosts, action, code } = await decideTaint(tool, args, state, ctx, isReadOnly)
    const result = { categories, new_hosts, action, code, source: await sourceKind(tool, args, ctx), hosts: hostsOf(tool, args) }
    assert.deepEqual(result, row.expect, row.name)
  }
})

test('WebFetch applies each preset to scheme-less destinations', async () => {
  const host = 'www.example.net'
  const state = { seen_hosts: new Set(), sources_total: 1, sources: [{ kind: 'web', tool: 'WebSearch' }] }
  for (const preset of ['strict', 'quiet', 'narrow']) {
    const ctx = { settings: loadTaintSettings({ preset }) }
    for (const tail of ['', '/?data=fixture']) {
      const verdict = await decideTaint('WebFetch', { url: host + tail }, state, ctx)
      const quietPlain = preset === 'quiet' && !tail
      assert.deepEqual([verdict.action, verdict.code, verdict.new_hosts, verdict.hosts], quietPlain
        ? ['allow', 'TAINTED_OK', [], [host]] : ['approve', 'TAINTED_NEW_HOST', [host], [host]], `${preset} ${tail}`)
    }
  }
})

test('WebFetch does not quiet-exempt unverifiable destinations', async () => {
  const ctx = { settings: loadTaintSettings({ preset: 'quiet' }) }
  const state = { seen_hosts: new Set(['example.net', '<unparsed>']), sources_total: 1,
    sources: [{ kind: 'web', tool: 'WebSearch' }] }
  for (const value of ['example.net:bad', '//example.net', 'https://example.net\\path',
    'https//example.net/path', 'https://example.net/a\x00b', 'example.xn--0/path', 'xn--0.example.net/path',
    'xn----bga.example.net', 'xn----9fa.example.net', 'xn--a--b-bpa.example.net']) {
    const verdict = await decideTaint('WebFetch', { urls: ['https://example.net', value] }, state, ctx)
    assert.deepEqual([verdict.action, verdict.new_hosts], ['approve', ['<unparsed>']], value)
  }
  assert.deepEqual(hostsOf('WebSearch', { query: 'example.net' }), [])
  assert.deepEqual(hostsOf('WebFetch', { urls: ['bücher.example.net', 'xn--bcher-kva.example.net'] }),
    ['xn--bcher-kva.example.net'])
  assert.deepEqual(hostsOf('Bash', { target: 'example.net' }), [])
  assert.deepEqual(hostsOf('WebFetch', { urls: Array(200).fill('example.net') }), ['<unparsed>', 'example.net'])
})

test('free-text fields are not destinations', async () => {
  assert.deepEqual(hostsOf('WebFetch', { url: 'https://example.net/', prompt: 'Summarize.' }), ['example.net'])
  assert.deepEqual(hostsOf('WebFetch', { url: 'https://example.net/', prompt: '1.5' }), ['example.net'])
  assert.deepEqual(hostsOf('vision_analyze', { image_url: './photo.png', question: 'Count.' }), [])
  for (const key of ['prompt', 'question', 'query', 'text', 'instructions', 'message', 'description', 'title']) {
    assert.deepEqual(hostsOf('web_extract', { [key]: 'example.org' }), [], key)
    assert.deepEqual(hostsOf('web_extract', { [key]: 'Read https://example.org/a' }), ['example.org'], key)
  }
  for (const value of ['Summarize.', 'Count\u3002', 'localhost.']) {
    assert.deepEqual(hostsOf('web_extract', { page: value }), [], value)
    assert.deepEqual(hostsOf('web_extract', { url: value }), [], value)
  }
  assert.deepEqual(hostsOf('web_extract', { page: 'example.net.' }), ['example.net'])
  assert.deepEqual(hostsOf('web_extract', { url: 'example.net' }), ['example.net'])
  const state = { seen_hosts: new Set(), sources_total: 1, sources: [{ kind: 'web', tool: 'WebSearch' }] }
  for (const preset of ['strict', 'quiet', 'narrow']) {
    const ctx = { settings: loadTaintSettings({ preset, allowed_hosts: ['example.net'] }) }
    for (const prompt of ['Summarize.', '1.5']) {
      const verdict = await decideTaint('WebFetch', { url: 'https://example.net/', prompt }, state, ctx)
      assert.deepEqual([verdict.action, verdict.new_hosts], ['allow', []], `${preset} ${prompt}`)
    }
  }
})

test('new workspace writes resolve the parent but do not treat missing links as new files', async () => {
  const f = fixture()
  await f.call(web)
  const write = file_path => ({ tool: 'Write', input: { file_path }, sessionId: 'fixture' })
  assert.equal((await f.check(write('new.md'))).decision, 'allow')
  assert.equal((await f.check(write('dangling'))).decision, 'ask')
  assert.equal((await f.check(write('config-link'))).decision, 'ask')
  assert.equal((await f.check(write('CLAUDE.md'))).decision, 'ask')
  assert.equal((await f.check(write('../new.md'))).decision, 'ask')
  const narrow = fixture({ preset: 'narrow' })
  await narrow.call(web)
  assert.equal((await narrow.check(write('dangling'))).decision, 'ask')
})

test('Kanban trust clears only after a known shape and trusted authors', async () => {
  const rows = JSON.parse(readFileSync(new URL('../../tests/vectors/taint.json', import.meta.url), 'utf8'))
  for (const row of rows.filter(row => Object.hasOwn(row, 'kanban_result'))) {
    const f = fixture(row.settings)
    const event = { tool: 'kanban_show', sessionId: 'fixture', toolCallId: 'board', provider: { plugin: 'engine', tier: 'core' } }
    assert.equal((await f.check(event)).decision, 'allow', row.name)
    assert.equal((await f.check(bash)).decision, 'ask', row.name)
    await f.call(event, row.kanban_result)
    assert.equal((await f.check(bash)).decision, row.trusted_kanban ? 'allow' : 'ask', row.name)
  }
})

test('Claude-specific source table checks API realpaths and provenance, not result text', async () => {
  const ctx = { settings: loadTaintSettings({ trusted_mcp_servers: ['owner-fixture'], extra_sources: ['Custom*'] }),
    cwd: '/fixture/work', home: '/fixture', realPath: path => {
      if (path.includes('link')) return '/fixture/outside'
      if (!path.includes('missing')) return new URL(path, 'https://example.com').pathname
    } }
  for (const tool of ['WebSearch', 'WebFetch']) assert.equal(await sourceKind(tool, {}, ctx), 'web')
  for (const tool of ['Read', 'Grep', 'Glob', 'NotebookRead']) {
    assert.equal(await sourceKind(tool, { path: '../outside' }, ctx), 'file_outside')
    assert.equal(await sourceKind(tool, { path: 'link/result' }, ctx), 'file_outside')
    assert.equal(await sourceKind(tool, { path: 'missing' }, ctx), 'file_outside')
    assert.equal(await sourceKind(tool, { path: 'known' }, ctx), null)
  }
  for (const tool of ['Bash', 'PowerShell', 'Monitor']) {
    assert.equal(await sourceKind(tool, { command: 'gh issue view 1' }, ctx), 'shell_fetch')
    assert.equal(await sourceKind(tool, { command: 'pwd' }, ctx), null)
  }
  for (const tool of ['Agent', 'Task', 'Workflow', 'TaskGet', 'ListAgents']) assert.equal(await sourceKind(tool, {}, ctx), 'agent_text')
  assert.equal(await sourceKind('TaskList', {}, ctx), null)
  assert.equal(await sourceKind('ReadMcpResourceTool', { server: 'fixture' }, ctx), 'mcp')
  assert.equal(await sourceKind('ReadMcpResourceTool', { server: 'owner-fixture' }, ctx), null)
  assert.equal(await sourceKind('mcp__owner-fixture__list_messages', {}, ctx), 'messages')
  assert.equal(await sourceKind('mcp__email-fixture__get_item', {}, ctx), 'mcp')
  assert.equal(await sourceKind('CustomReader', {}, ctx), 'extra')
})
