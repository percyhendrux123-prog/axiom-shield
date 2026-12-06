import { strict as assert } from 'node:assert'
import test from 'node:test'
import { register } from '../shield/hooks/register.js'

const pinDir = '/fixture/pins'
const logPath = `${pinDir}/taint.log`
const secret = 'FIXTURE_RAW_VALUE'

function fixture(options = {}) {
  const files = new Map(), hooks = new Map(), versions = new Map()
  let version = 0
  register((event, ...args) => { hooks.set(event, args.at(-1)); return { catch() {} } }, { pin_dir: pinDir, ...options })
  const $ = {
    env: { get: key => key === 'HOME' ? '/fixture' : undefined },
    session: { cwd: () => '/fixture/work' },
    tool: { list: () => [] },
    command: { register() {} },
    ui: { invalidate() {} },
    fs: {
      exists: async path => files.has(path),
      stat: async (path, init) => {
        assert.deepEqual(init, { resolve: true })
        if (path === pinDir || path === '/fixture/work') return { kind: 'dir', realPath: path }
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
  return { $, hooks, files,
    call: (event, result = { text: secret }) => hooks.get('tool.call')($, event, async () => result),
    check: (event, decided = { decision: 'allow', decider: 'default' }) => hooks.get('tool.check')($, event, async () => decided),
    turn: event => hooks.get('turn.start')($, event, e => e),
  }
}

const bash = { tool: 'Bash', input: { command: 'ls' }, sessionId: 'fixture' }
const web = { tool: 'WebFetch', input: { url: `https://example.com/path?note=${secret}` }, sessionId: 'fixture' }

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
  assert.equal(await f.check(event, denied), denied)
  assert.equal(await f.check(event, ask), ask)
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

test('sub-agent identity taints its own actions, Agent result also taints the parent', async () => {
  const f = fixture()
  assert.equal((await f.check({ ...bash, agentId: 'child' })).decision, 'ask')
  assert.equal((await f.check(bash)).decision, 'allow')
  await f.call({ tool: 'Agent', input: { prompt: 'fixture' }, sessionId: 'fixture' })
  assert.equal((await f.check(bash)).decision, 'ask')
})

test('engine failure holds consequential calls and does not overwrite deny', async () => {
  const f = fixture()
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

test('pin store protection remains first even when only taint is enabled', async () => {
  const f = fixture({ modules: ['taint'] })
  await f.call(web)
  const event = { ...bash, input: { command: `ls ${pinDir}` } }
  assert.match((await f.call(event)).deny, /pin store/)
  assert.equal((await f.check(event)).decision, 'deny')
  assert.ok(!f.files.has(logPath))
})
