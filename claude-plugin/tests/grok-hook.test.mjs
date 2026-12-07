import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

function setup(t) {
  const home = mkdtempSync(join(tmpdir(), 'shield-grok-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const root = join(home, 'detached plugin'), data = join(home, 'plugin data'), work = join(home, 'workspace')
  cpSync(new URL('../shield/', import.meta.url), root, { recursive: true })
  mkdirSync(data, { mode: 0o700 }); mkdirSync(work)
  const { hooks } = JSON.parse(readFileSync(join(root, '.grok-plugin/plugin.json')))
  const [group] = JSON.parse(readFileSync(join(root, hooks))).hooks.PreToolUse
  const [hook] = group.hooks
  assert.equal(hook.failClosed, true)
  assert.equal(group.matcher, undefined)
  const env = { PATH: process.env.PATH, HOME: home, GROK_PLUGIN_ROOT: root, GROK_PLUGIN_DATA: data, GROK_HOOK_EVENT: 'pre_tool_use' }
  function invoke(toolName, toolInput, code, extra = {}, raw) {
    const event = { hookEventName: 'pre_tool_use', hook_event_name: 'PreToolUse', sessionId: 'fixture',
      cwd: work, workspaceRoot: work, toolName, toolUseId: 'call', toolInput, toolInputTruncated: false, ...extra }
    const run = spawnSync(join(root, 'hooks', hook.command), { input: raw ?? JSON.stringify(event), env, cwd: work,
      timeout: 3500, encoding: 'utf8' })
    assert.equal(run.status, code, run.stderr || run.error?.message)
    assert.equal(run.stderr, '')
    if (code === 0) assert.equal(run.stdout, '')
    else assert.equal(JSON.parse(run.stdout).decision, 'deny')
    return run.stdout
  }
  return { invoke, data, work, env }
}

test('clean known local read and shell defer to Grok', t => {
  const { invoke, work } = setup(t)
  writeFileSync(join(work, 'fixture.txt'), 'local')
  invoke('read_file', { target_file: 'fixture.txt', offset: 1, limit: 20 }, 0)
  invoke('run_terminal_cmd', { command: 'pwd', timeout: 120000, is_background: false }, 0)
  invoke('run_terminal_cmd', { command: 'pwd', timeout: 0 }, 2)
  invoke('read_file', { target_file: 'fixture.txt', unknown_option: true }, 2)
  invoke('read_file', { target_file: 'fixture.txt', path: 'different.txt' }, 2)
})

test('web source marks the session before dispatch and subsequent shell is vetoed', t => {
  const { invoke } = setup(t)
  invoke('web_search', { query: 'fiction' }, 0)
  assert.match(invoke('bash', { command: 'imsg send --to fixture --text hello' }, 2), /untrusted/)
  invoke('bash', { command: 'pwd' }, 0, { sessionId: 'other' })
})

test('synthetic credential-bearing arguments are denied even in a clean session', t => {
  const { invoke } = setup(t)
  const literal = 'ghp_' + 'a'.repeat(36)
  assert.doesNotMatch(invoke('fixture__send', { body: literal }, 2), new RegExp(literal))
})

test('shell reads taint on outside or uncertain provenance but not a proved workspace file', t => {
  const { invoke, work } = setup(t)
  const sub = join(work, 'sub')
  mkdirSync(sub)
  writeFileSync(join(work, 'inside.txt'), 'fixture')
  writeFileSync(join(work, '..', 'outside.txt'), 'fixture')
  symlinkSync(join(work, '..', 'outside.txt'), join(work, 'link.txt'))
  const send = { command: 'imsg send --to fixture --text hello' }
  invoke('bash', { command: 'cat ../inside.txt' }, 0, { cwd: sub })
  invoke('bash', send, 0)
  for (const [i, command] of ['cat ../../outside.txt', 'cat ../link.txt', 'cat missing.txt',
    'cat *.txt', 'cat < ../inside.txt', 'cd .. && cat inside.txt', 'grep fixture ../../outside.txt',
    'sed -n 1p ../../outside.txt'].entries()) {
    const sessionId = `outside-${i}`
    invoke('bash', { command }, 0, { cwd: sub, sessionId })
    assert.match(invoke('bash', send, 2, { sessionId }), /untrusted/, command)
  }
  invoke('bash', { command: 'cat inside.txt' }, 0, { cwd: undefined, sessionId: 'unknown-cwd' })
  assert.match(invoke('bash', send, 2, { sessionId: 'unknown-cwd' }), /untrusted/)
})

test('unrecognized or truncated envelopes deny', t => {
  const { invoke } = setup(t)
  invoke('future_tool', {}, 2)
  invoke('bash', { command: 'pwd' }, 2, { toolInputTruncated: true })
  invoke('bash', { command: 'pwd' }, 2, { tool_name: 'read_file' })
  invoke('bash', {}, 2, {}, '{')
})

test('canonical completeness must be false and both spellings must agree', t => {
  const { invoke } = setup(t)
  const valid = { command: 'pwd' }
  invoke('bash', valid, 0, { tool_input_truncated: false })
  invoke('bash', { ...valid, description: 'fixture' }, 0, { tool_input: { description: 'fixture', ...valid } })
  invoke('bash', valid, 2, { toolInputTruncated: undefined })
  invoke('bash', valid, 2, { toolInputTruncated: undefined, tool_input_truncated: false })
  for (const bad of [true, null, 0, 'false']) invoke('bash', valid, 2, { tool_input_truncated: bad })
  invoke('bash', valid, 2, { hook_event_name: null })
  invoke('bash', valid, 2, { toolUseId: undefined })
  invoke('bash', [], 2)
})

test('duplicate decoded keys deny at any object depth', t => {
  const { invoke, work } = setup(t)
  const prefix = `{"hookEventName":"pre_tool_use","sessionId":"fixture","toolUseId":"call","cwd":${JSON.stringify(work)},"toolInputTruncated":false,`
  const valid = '"toolName":"bash","toolInput":{"command":"pwd"}}'
  invoke('bash', {}, 0, {}, prefix + valid)
  invoke('bash', {}, 0, {}, prefix + '"metadata":[{"note":"\\\"key\\\": {}"},{"note":"fixture"}],' + valid)
  invoke('bash', {}, 2, {}, prefix + '"toolInputTruncated":false,' + valid)
  invoke('bash', {}, 2, {}, prefix + '"toolName":"bash","toolInput":{"\\u0063ommand":"pwd","command":"pwd"}}')
  invoke('bash', {}, 2, {}, prefix + '"metadata":[{"note":"x","note":"x"}],' + valid)
})

test('native tilde reads require an authoritative absolute home', t => {
  const { invoke, env } = setup(t)
  invoke('read_file', { target_file: '~/fixture.txt' }, 0, { cwd: undefined })
  env.HOME = 'fixture-home'
  invoke('read_file', { target_file: '~/fixture.txt' }, 2, { cwd: undefined })
})

test('configured store corruption and direct canary paths deny', t => {
  const { invoke, data } = setup(t)
  assert.match(invoke('read_file', { file_path: join(data, 'canary.key') }, 2), /store/)
  writeFileSync(join(data, 'canary.key'), 'not-a-key', { mode: 0o600 })
  invoke('bash', { command: 'pwd' }, 2)
})
