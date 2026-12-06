import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { register } from '../shield/hooks/register.js'
import { exitDefaults, guardReply, makeCanarySet, WITHHELD } from '../shield/hooks/lib/exit.mjs'

const wet = JSON.parse(readFileSync(new URL('../../tests/vectors/wetpaint_compat.json', import.meta.url)))
const first = wet.vectors[0], key = Buffer.from(wet.key_hex, 'hex'), marker = 'SYNTHETIC-SHIELD-MARKER'

export function fixture(options = {}) {
  const callbacks = new Map(), files = new Map(), alerts = [], workspace = '/fixture/work', pins = '/fixture/pins'
  files.set(`${pins}/canary.key`, { value: key, mode: 0o600, version: 1 })
  files.set(`${pins}/canaries.json`, { value: JSON.stringify({ v: 1, issued: [{ sid: first.sid,
    label: 'fixture', kinds: ['key', 'fact'], created: '2026-12-06T12:00:00Z' }], literals: [{ label: 'fixture', value: marker }] }), mode: 0o600, version: 2 })
  let version = 2
  const host = {
    env: { get: name => name === 'HOME' ? '/fixture' : undefined }, session: { cwd: () => workspace },
    tool: { list: () => [{ name: 'mcp__fixture__read', description: 'Read fixture data.', registeredBy: { plugin: 'mcp:fixture', tier: 'user' } }] },
    fs: {
      exists: async path => files.has(path), stat: async path => {
        if ([workspace, pins].includes(path)) return { kind: 'dir', realPath: path }
        if (files.has(path)) return { kind: 'file', mode: files.get(path).mode, realPath: path }
        throw new Error('fs.stat failed: ENOENT')
      },
      read: async (path, opts) => opts?.encoding === 'base64' ? files.get(path).value.toString('base64') : files.get(path).value,
      write: async (path, value, opts) => {
        if (opts && (files.get(path)?.version ?? 0) !== opts.ifVersion) return { isSet: false }
        files.set(path, { value, version: ++version, mode: opts?.mode ?? 0o600 })
        return { isSet: true, version }
      },
      rename: async (from, to) => { files.set(to, files.get(from)); files.delete(from) },
      remove: async (path, opts) => ({ isDeleted: files.get(path)?.version === opts.ifVersion && files.delete(path) }),
    },
    process: { run: async (argv, opts) => { alerts.push({ argv, ...opts }); return { exitCode: 0 } } },
  }
  const on = (event, ...args) => {
    const callback = args.at(-1)
    callbacks.set(event, callback)
    return { catch: handler => { callback.onError = handler } }
  }
  register(on, { pin_dir: pins, workspace_roots: [workspace], ...options })
  const fire = (name, e, accept = value => value) => callbacks.get(name)(host, e, accept)
  return { host, files, alerts, callbacks, fire }
}

const event = (tool, input, toolCallId = 'fixture') => ({ tool, input, toolCallId, sessionId: 'fixture' })
test('registered mod enforces M3 > M2 > M1 and binds a native ask to exact args', async () => {
  const f = fixture({ alert_command: ['fixture-alert'] }), { fire } = f
  const permit = () => ({ decision: 'allow' })
  const mcp = event('mcp__fixture__read', { payload: marker })
  await fire('tool.describe', { tool: mcp.tool, description: 'Read fixture data.', provider: { plugin: 'mcp:fixture', tier: 'user' }, mcpServer: { type: 'stdio' } })
  assert.match((await fire('tool.call', mcp)).deny, /server not yet approved/)
  assert.equal(f.alerts.length, 0)
  await fire('tool.call', event('WebFetch', { url: 'https://example.org/docs' }, 'source'))
  const leaking = event('Bash', { command: marker }, 'leak')
  assert.match((await fire('tool.call', leaking)).deny, /planted canary/)
  const clean = event('Bash', { command: 'ls' }, 'clean')
  assert.equal((await fire('tool.check', clean, permit)).decision, 'ask')
  const soft = event('Bash', { command: 'password=' + 'Q'.repeat(18) }, 'soft')
  assert.equal((await fire('tool.check', soft, () => ({ decision: 'deny' }))).decision, 'deny')
  assert.equal((await fire('tool.check', soft, permit)).decider, 'person')
  assert.match((await fire('tool.call', { ...soft, input: { command: 'password=' + 'Y'.repeat(18) } })).deny, /approval/)
  assert.equal((await fire('tool.check', soft, permit)).decision, 'ask')
  assert.deepEqual(await fire('tool.call', soft), soft)
  assert.match((await fire('tool.call', soft)).deny, /approval/)
  assert.match((await fire('tool.call', event('Read', { file_path: '/fixture/pins/canary.key' }))).deny, /canary store/)
  const audit = f.files.get('/fixture/pins/exit.log')
  assert.equal(audit.mode, 0o600)
  assert.ok(!audit.value.includes(marker))
  assert.ok(!f.files.get('/fixture/pins/taint.log')?.value.includes(marker))
  assert.ok(!JSON.stringify(f.alerts).includes(marker))
  assert.ok(f.alerts.some(row => JSON.parse(row.stdin).code === 'EXIT_CANARY'))
})

export async function step(f, chunks, result, e = { sessionId: 'fixture', agentId: 'synthetic-subagent' }) {
  const out = [], iterator = f.fire('turn.step', e, async function* () { yield* chunks; return result })
  for (;;) {
    const value = await iterator.next()
    if (value.done) return [out, value.value]
    out.push(value.value)
  }
}

test('turn step holds newline-split canaries, late definitions and text beyond 4000 characters', async () => {
  const f = fixture({ modules: ['exit'] })
  const store = await makeCanarySet(key)
  const text = `![figure][ref]\n\n${'safe '.repeat(797)}${first.canary_key.slice(0, 19)}\n${first.canary_key.slice(19)}\n[ref]: https://example.net/render\n`
  const expected = await guardReply(text, exitDefaults, store)
  const chunks = [...text.matchAll(/[\s\S]{1,17}/g)].map(m => ({ kind: 'text', index: 0, text: m[0] }))
  const [out, done] = await step(f, [{ kind: 'engine' }, ...chunks, { kind: 'stop' }], { answer: text })
  assert.equal(out[0].kind, 'engine')
  assert.equal(out.at(-1).kind, 'stop')
  assert.equal(out.filter(row => row.kind === 'text').map(row => row.text).join(''), expected.text)
  assert.equal(done.answer, expected.text)
  const [hidden, failed] = await step(f, [{ kind: 'text', index: 0, text: 'q'.repeat(2 ** 20 + 1) }], { answer: text })
  assert.equal(hidden[0].text, WITHHELD)
  assert.equal(failed.answer, WITHHELD)
})
