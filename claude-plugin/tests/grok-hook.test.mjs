import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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
  return { invoke, data, work }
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

test('unrecognized or truncated envelopes deny', t => {
  const { invoke } = setup(t)
  invoke('future_tool', {}, 2)
  invoke('bash', { command: 'pwd' }, 2, { toolInputTruncated: true })
  invoke('bash', { command: 'pwd' }, 2, { tool_name: 'read_file' })
  invoke('bash', {}, 2, {}, '{')
})

test('configured store corruption and direct canary paths deny', t => {
  const { invoke, data } = setup(t)
  assert.match(invoke('read_file', { file_path: join(data, 'canary.key') }, 2), /store/)
  writeFileSync(join(data, 'canary.key'), 'not-a-key', { mode: 0o600 })
  invoke('bash', { command: 'pwd' }, 2)
})
