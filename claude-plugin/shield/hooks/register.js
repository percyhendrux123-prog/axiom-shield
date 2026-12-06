import { createGate, decide, ENGINE_ERROR, PROTECTED, protects, timestamp } from './lib/gate.mjs'
import { makeStore, pinPaths, reviewPending, StoreError } from './lib/store.mjs'
import { appendTaintLog, loadTaintSettings, makeTaintHooks } from './lib/taint.mjs'
import { canonical, fingerprint } from './lib/canonical.mjs'
import { allowedFromFile, base64Bytes, decideExit, EXIT_ERROR, exitDefaults, guardStep,
  loadExitConfig, makeCanarySet, readCanarySet, scan, WITHHELD } from './lib/exit.mjs'
import { isInside } from './lib/vendor/standing-policy.mjs'

// Compose the host's file operations without exposing them to policy logic.
function filesystem({ exists, read, stat, lstat, write, rename, remove }) {
  async function statIfPresent(path, lookup = stat) {
    try { return await lookup(path) }
    catch (error) {
      if (/ failed: ENOENT$/.test(error?.message ?? '')) return undefined
      throw error
    }
  }
  return {
    stat: statIfPresent,
    lstat: path => statIfPresent(path, lstat),
    read: async path => {
      if (!(await exists(path))) return null
      const info = await statIfPresent(path)
      if (info?.kind !== 'file' || info.isLink) throw new Error('Shield store is not a regular file')
      return read(path)
    },
    claim: async path => {
      const result = await write(path, 'axiom-shield mod lock\n', { ifVersion: 0 })
      return result.isSet ? result.version : null
    },
    release: async (path, version) => {
      if (!(await remove(path, { ifVersion: version })).isDeleted) throw new Error('Shield lost its store lock')
    },
    replace: async (path, contents, mode, withoutMode) => {
      const suffix = Array.from(crypto.getRandomValues(new Uint32Array(4)), x => x.toString(16).padStart(8, '0')).join('')
      const temp = `${path}.shield-${suffix}`
      // Mods writes do not have a mode option. Validate any mode the host
      // reports on the resulting file before renaming it into place.
      const created = await write(temp, contents, { ifVersion: 0 })
      if (!created.isSet) throw new Error('Shield temporary file already exists')
      let version = created.version
      try {
        if (mode) {
          const info = await statIfPresent(temp, lstat)
          if (info?.kind !== 'file' || info.isLink) throw new Error('Unsafe Shield temporary file')
          if (typeof info.mode === 'number') {
            if ((info.mode & 0o777) !== mode) throw new Error('Unsafe Shield file mode')
          } else {
            // Claude Code omits POSIX mode; only sanitized exit audit rows may opt in.
            if (!withoutMode) throw new Error('Private Shield file mode unavailable')
            const updated = await write(temp, withoutMode(), { ifVersion: version })
            if (!updated.isSet) throw new Error('Shield temporary file changed')
            version = updated.version
          }
        }
        await rename(temp, path)
      }
      catch (error) { await remove(temp, { ifVersion: version }); throw error }
    },
  }
}

function hookIo($) {
  async function privateFile(path) {
    if (!(await $.fs.exists(path))) return false
    const info = await $.fs.stat(path, { resolve: false })
    if (info?.kind !== 'file' || info.isLink || (typeof info.mode === 'number' && (info.mode & 0o777) !== 0o600)) throw new Error('Unsafe canary store file')
    return true
  }
  return {
    ...filesystem({
      exists: path => $.fs.exists(path), read: path => $.fs.read(path),
      stat: path => $.fs.stat(path, { resolve: true }),
      lstat: path => $.fs.stat(path, { resolve: false }),
      write: (path, data, init) => $.fs.write(path, data, init),
      rename: (from, to) => $.fs.rename(from, to), remove: (path, init) => $.fs.remove(path, init),
    }),
    home: () => $.env.get('HOME'), envDir: () => $.env.get('AXIOM_SHIELD_PIN_DIR'),
    cwd: () => $.session.cwd(), tools: () => $.tool.list(),
    // A missing process API throws here; the exit alert catches it and records alert_error.
    run: (argv, init) => $.process.run(argv, init),
    readPrivate: async path => await privateFile(path) ? $.fs.read(path) : null,
    async readBytes(path) {
      // Do not coerce a lossy text read into cryptographic key bytes.
      if (!(await privateFile(path))) return null
      // Mods API: read(path, { as: 'bytes' }) resolves { base64 } (standard, padded).
      const raw = await $.fs.read(path, { as: 'bytes' })
      if (raw instanceof Uint8Array) return raw
      const b64 = typeof raw?.base64 === 'string' ? raw.base64 : null
      if (b64 !== null && /^[A-Za-z0-9+/]{43}=$/.test(b64)) return base64Bytes(b64)
      throw new Error('The Mods API did not provide a lossless canary key read')
    },
  }
}

const modulesDefault = ['pinning', 'taint', 'exit']
const canaryProtected = 'Axiom Shield blocked access to its canary store or owner command.'
const sourceOption = value => typeof value === 'string' && !value.includes('\0') ? value : ''
const envelope = new Set(['tool', 'provider', 'toolCallId', 'callId', 'sessionId', 'agentId', 'turnId', 'isReadOnly', 'origin', 'for'])
const input = e => e.input ?? e.args ?? e.params ?? Object.fromEntries(Object.entries(e).filter(([key]) => !envelope.has(key)))
const callKey = e => {
  const id = e.toolCallId ?? e.callId
  return id == null || !e.sessionId ? null : JSON.stringify([e.sessionId, e.agentId ?? null, id])
}
const argsHash = async args => { try { return await fingerprint(args) } catch { return null } }

const exitLogTails = new Map()
function appendExitLog(io, directory, row) {
  const pending = (exitLogTails.get(directory) ?? Promise.resolve()).then(() => writeExitLog(io, directory, row))
  const tail = pending.catch(() => {})
  exitLogTails.set(directory, tail)
  void tail.then(() => { if (exitLogTails.get(directory) === tail) exitLogTails.delete(directory) })
  return pending
}
async function writeExitLog(io, directory, row) {
  const lock = `${directory}/pending/.mod-lock`, log = `${directory}/exit.log`
  let claim = await io.claim(lock)
  if (typeof setTimeout === 'function') for (let attempt = 0; !claim && attempt < 8; attempt++) {
    await new Promise(resolve => setTimeout(resolve, 10))
    claim = await io.claim(lock)
  }
  if (!claim) throw new Error('Shield exit log is busy')
  try {
    const info = await io.lstat(log)
    if (info && (info.kind !== 'file' || info.isLink ||
      (typeof info.mode === 'number' && (info.mode & 0o777) !== 0o600))) throw new Error('Unsafe exit log')
    const old = await io.read(log) ?? ''
    if (old && !old.endsWith('\n')) throw new Error('Incomplete exit log')
    await io.replace(log, old + canonical(row) + '\n', 0o600, () => {
      row.mode_unverified = true
      return old + canonical(row) + '\n'
    })
  } finally { await io.release(lock, claim) }
}

function makeExit(settings, location, queue) {
  const approvedChecks = new Map()
  let allowCache, allowWarned = false, activeAlerts = 0
  const protect = /(?<![\w.-])(?:canary\.key|canaries\.json)(?![\w.-])|(?:\baxiom-shield\b|\bpython(?:3(?:\.\d+)?)?\s+-m\s+axiom_shield\b)[^\n]{0,240}\bcanary\b/
  const localName = path => typeof path === 'string' && path && !path.includes('\0')

  async function paths(io) {
    const pin = await location(io)
    const source = settings.canary_dir ? await pinPaths({ ...io, envDir: () => '' }, settings.canary_dir) : pin
    return { directory: pin.directory, canaryDir: source.directory, spellings: source.spellings }
  }
  async function replySettings(io) {
    if (!settings.allowed_hosts_file) return settings
    if (!allowCache) allowCache = (async () => {
      try {
        const source = settings.allowed_hosts_file
        const path = source.startsWith('~/') ? `${await io.home()}/${source.slice(2)}` : source.startsWith('/') ? source : `${await io.cwd()}/${source}`
        return { ...settings, allowed_hosts: [...settings.allowed_hosts, ...allowedFromFile(await io.read(path))] }
      } catch {
        if (!allowWarned) console.warn('Axiom Shield: invalid exit allow file; using strict/hold/block.')
        allowWarned = true
        return { ...settings, exit_preset: 'strict', reply_guard: 'hold', secret_policy: 'block' }
      }
    })()
    return allowCache
  }
  async function localPath(io, name) {
    if (!localName(name)) return false
    const cwd = await io.cwd(), home = await io.home()
    const path = name.startsWith('~/') ? `${home}/${name.slice(2)}` : name.startsWith('/') ? name : `${cwd}/${name}`
    let real = (await io.stat(path))?.realPath
    if (!real && !(await io.lstat(path))) {
      const edge = path.lastIndexOf('/'), leaf = path.slice(edge + 1)
      if (!leaf || leaf === '.' || leaf === '..') return false
      const parent = await io.stat(path.slice(0, edge) || '/')
      if (parent?.kind === 'dir' && parent.realPath) real = `${parent.realPath.replace(/\/+$/, '')}/${leaf}`
    }
    const roots = settings.workspace_roots.length ? settings.workspace_roots : [cwd]
    const realHome = (await io.stat(home))?.realPath ?? home
    for (const root of roots) {
      const base = root.startsWith('~/') ? `${home}/${root.slice(2)}` : root.startsWith('/') ? root : `${cwd}/${root}`
      const info = await io.stat(base), resolved = info?.realPath
      if (info?.kind === 'dir' && resolved && resolved !== '/' && resolved !== realHome && isInside(real, resolved)) return true
    }
    return false
  }
  async function protectAccess(io, args, source, tool) {
    const serialized = JSON.stringify(args)
    if (protect.test(serialized)) return true
    const value = args?.file_path ?? args?.path
    if (['Read', 'Grep', 'Glob', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit'].includes(tool) && (localName(value) || ['Grep', 'Glob'].includes(tool))) {
      const raw = value ?? '.', cwd = await io.cwd(), home = await io.home()
      const path = raw.startsWith('~/') ? `${home}/${raw.slice(2)}` : raw.startsWith('/') ? raw : `${cwd}/${raw}`
      const real = (await io.stat(path))?.realPath
      if (source.spellings.some(dir => real === `${dir}/canary.key` || real === `${dir}/canaries.json` ||
          (['Grep', 'Glob'].includes(tool) && real && isInside(dir, real)))) return true
    }
    return false
  }
  async function record(io, source, store, e, surface, code, findings, outcome, args, hosts = []) {
    const safe = async value => value == null ? null : String(value).length > 200 || (await scan(String(value), store)).length ? '<redacted>' : String(value)
    const evidence = new Map()
    for (const f of findings) {
      const note = { kind: f.kind, view: f.view, ...(f.rule ? { rule: f.rule } : {}), ...(f.label ? { label: await safe(f.label) } : {}) }
      evidence.set(JSON.stringify(note), note)
    }
    const row = { v: 1, at: timestamp(), host: 'claude-code', session: await safe(e.sessionId), surface,
      tool: surface === 'tool' ? await safe(e.tool) : null, args_sha256: args ? await argsHash(args) : null,
      code, findings: [...evidence.values()], hosts, outcome, canary: store.on ? 'on' : 'off' }
    try { await queue(() => appendExitLog(io, source.directory, row)) }
    catch { console.warn('Axiom Shield could not append an exit audit row.') }
    return row
  }
  function alert(io, source, row) {
    if (!settings.alert_command.length) return
    if (activeAlerts >= 4) { console.warn('Axiom Shield exit alert capacity exhausted.'); return }
    activeAlerts++
    void (async () => {
      try {
        const result = await io.run(settings.alert_command, { stdin: canonical(row) + '\n', shell: false, timeoutMs: 5000 })
        if (result?.exitCode !== 0) throw new Error('Exit alert failed')
      } catch {
        try { await queue(() => appendExitLog(io, source.directory, { ...row, at: timestamp(), alert_error: true })) }
        catch { console.warn('Axiom Shield could not record an exit alert failure.') }
      } finally { activeAlerts-- }
    })()
  }
  async function inspect(io, e, check) {
    const args = input(e), source = await paths(io)
    if (await protectAccess(io, args, source, e.tool)) return { deny: canaryProtected }
    let store, storeError = false
    try { store = await readCanarySet(io, source.canaryDir) }
    catch { store = await makeCanarySet(null); storeError = true }
    const ctx = { native: e.provider ? e.provider.plugin === 'engine' && e.provider.tier === 'core' : !e.tool.startsWith('mcp__'),
      localPath: path => localPath(io, path), storeError }
    const decision = await decideExit(e.tool, args, await replySettings(io), store, ctx)
    const identity = callKey(e), prior = identity && approvedChecks.get(identity)
    if (identity) approvedChecks.delete(identity)
    if (decision.action === 'approve' && !check) {
      if (prior?.tool === e.tool && prior.code === decision.code && prior.hash === await argsHash(args)) return {}
      return { deny: decision.message }
    }
    if (decision.code !== 'EXIT_CLEAN') {
      const row = await record(io, source, store, e, 'tool', decision.code, decision.findings,
        { allow: 'seen', block: 'blocked', approve: 'asked' }[decision.action], decision.code === 'EXIT_ENGINE_ERROR' ? null : args, decision.hosts)
      if (decision.action === 'block') alert(io, source, row)
    }
    if (decision.action === 'block') return { deny: decision.message }
    if (decision.action === 'approve') {
      const hash = await argsHash(args)
      if (!identity || !hash) return { deny: EXIT_ERROR }
      if (approvedChecks.size >= 1000) approvedChecks.delete(approvedChecks.keys().next().value)
      approvedChecks.set(identity, { tool: e.tool, code: decision.code, hash })
      return { ask: { decision: 'ask', decider: 'person', reason: decision.message } }
    }
    return {}
  }
  return { inspect, reset: e => approvedChecks.delete(callKey(e)),
    async scrubTaint(io, row) {
      if (!row.new_hosts?.length) return row
      try {
        const store = await readCanarySet(io, (await paths(io)).canaryDir)
        const hosts = []
        for (const host of row.new_hosts) hosts.push((await scan(host, store)).length ? '<redacted>' : host)
        return { ...row, new_hosts: hosts }
      } catch { return { ...row, new_hosts: ['<redacted>'] } }
    },
    async *step(io, e, next) {
      const effective = await replySettings(io)
      if (effective.reply_guard === 'off') return yield* next(e)
      return yield* guardStep(next(e), async () => {
        const source = await paths(io)
        return { settings: effective, store: await readCanarySet(io, source.canaryDir) }
      }, async (store, findings) => record(io, await paths(io), store, e, 'reply', 'EXIT_REPLY_REWRITTEN', findings, 'rewritten'))
    } }
}

// Enforce pins for one offer or call; module state arrives as an argument.
async function enforceHook({ gate, hidden, queue, location, pinning }, offer, $, e, next) {
  const io = hookIo($)
  function refuse(message) {
    if (!offer) return { deny: message }
    if (e.for === 'list') {
      hidden.add(e.tool)
      return { isOffered: false, breakPromptCache: true }
    }
    return { isOffered: false }
  }
  try {
    if (offer && e.provider?.plugin === 'engine' && e.provider?.tier === 'core') return next(e)
    const paths = await location(io)
    if (!offer && protects(e, paths.spellings)) return refuse(PROTECTED)
    const definition = pinning ? await gate.inspect(e.tool, offer ? e.provider : undefined, io) : null
    if (!offer && definition?.kind === 'mcp' && protects(e, paths.spellings, true)) return refuse(PROTECTED)
    if (definition) {
      const store = makeStore(io, paths.directory)
      const result = await decide(definition, await store.pins())
      if (result.pending_entry) await queue(() => store.record(result.pending_entry))
      if (result.action === 'block') return refuse(result.message)
    }
  } catch (error) {
    return refuse(error instanceof StoreError ? error.message : ENGINE_ERROR)
  }
  const result = await next(e)
  if (offer && e.for === 'list' && result?.isOffered && hidden.delete(e.tool)) return { ...result, breakPromptCache: true }
  return result
}

export function register(on, options = {}) {
  const configError = (options.pin_dir !== undefined && typeof options.pin_dir !== 'string') ||
    (options.pin_plugin_tools !== undefined && typeof options.pin_plugin_tools !== 'boolean')
  const gate = createGate({ pinPluginTools: options.pin_plugin_tools ?? true })
  const hidden = new Set()
  let tail = Promise.resolve()
  function queue(fn) {
    const result = tail.then(fn)
    tail = result.catch(() => {})
    return result
  }
  const location = async io => {
    if (configError) throw new Error('Invalid Shield configuration')
    return pinPaths(io, options.pin_dir)
  }
  let settings, modules, exitSettings
  try {
    modules = Object.hasOwn(options, 'modules') ? options.modules : modulesDefault
    if (!Array.isArray(modules) || modules.some(name => !modulesDefault.includes(name))) throw new Error('Invalid Shield module')
    settings = loadTaintSettings({ ...options, modules: modules.filter(name => name !== 'exit') })
  }
  catch {
    console.warn('Axiom Shield: invalid shared configuration; using strict/session and strict/hold/block.')
    settings = loadTaintSettings({ taint_scope: 'session' })
    modules = modulesDefault
    exitSettings = { ...exitDefaults, exit_preset: 'strict', canary_dir: sourceOption(options.canary_dir) }
  }
  if (modules.includes('exit') && !exitSettings) try { exitSettings = loadExitConfig(options, settings) }
  catch {
    console.warn('Axiom Shield: invalid exit configuration; using strict/hold/block.')
    exitSettings = { ...exitDefaults, exit_preset: 'strict', canary_dir: sourceOption(options.canary_dir),
      workspace_roots: settings.workspace_roots, allowed_hosts: settings.allowed_hosts }
  }
  const exit = exitSettings ? makeExit(exitSettings, location, queue) : null
  const pinning = settings.modules.includes('pinning')
  const taint = settings.modules.includes('taint') ? makeTaintHooks(settings, (io, row) => queue(async () => {
    const { directory } = await location(io)
    await appendTaintLog(io, directory, exit ? await exit.scrubTaint(io, row) : row)
  })) : null

  on('session.start', async ($, e, next) => {
    gate.clear()
    hidden.clear()
    await $.command.register({ name: 'shield', description: 'Review pending tool definition changes (owner only)' })
    await $.ui.invalidate('tool.offer')
    return next(e)
  })

  on('tool.describe', async ($, e, next) => {
    // Observe the event as delivered; never edit even an unapproved description.
    gate.describe(e)
    return next(e)
  }).catch(($, e, next) => next(e))

  const state = { gate, hidden, queue, location, pinning }
  if (pinning) on('tool.offer', async ($, e, next) => enforceHook(state, true, $, e, next)).catch(($, e, next) => next.called ? next(e) : { isOffered: false, breakPromptCache: true })
  on('tool.call', async ($, e, next) => enforceHook(state, false, $, e, async value => {
    const decision = exit ? await exit.inspect(hookIo($), value, false) : null
    if (decision?.deny) return { deny: decision.deny }
    return taint ? taint.observe(hookIo($), value, next) : next(value)
  }))
    .catch(($, e, next) => next.called ? next(e) : { deny: ENGINE_ERROR })

  if (taint) {
    on('turn.start', async ($, e, next) => { await taint.turn(hookIo($), e); return next(e) })
  }
  if (taint || exit) {
    on('tool.check', async ($, e, next) => {
      exit?.reset(e)
      const decided = await next(e)
      if (decided?.decision === 'deny') {
        try { return taint ? await taint.check(hookIo($), e, decided) : decided }
        catch { return decided }
      }
      const pin = await enforceHook(state, false, $, e, () => null)
      if (pin?.deny) return { decision: 'deny', reason: pin.deny }
      const decision = exit ? await exit.inspect(hookIo($), e, true) : null
      if (decision?.deny) return { decision: 'deny', reason: decision.deny }
      const candidate = decision?.ask ?? decided
      return taint ? taint.check(hookIo($), e, candidate) : candidate
    }).catch(async ($, e, next) => {
      if (next.called) try {
        const decided = await next(e)
        if (decided?.decision === 'deny') return decided
      } catch { /* The downstream result is unavailable. */ }
      return exit ? { decision: 'deny', reason: EXIT_ERROR } : { decision: 'ask', decider: 'person' }
    })
  }
  if (exit && (exitSettings.reply_guard !== 'off' || exitSettings.allowed_hosts_file)) {
    on('turn.step', async function* ($, e, next) {
      return yield* exit.step(hookIo($), e, next)
    }).catch(async function* () {
      yield { kind: 'text', index: 0, text: WITHHELD }
      return { answer: WITHHELD }
    })
  }

  on('command.run', { command: 'shield' }, async ($, e) => {
    const display = text => ({ text, isTextDisplayOnly: true })
    if (e.origin?.kind !== 'composer') return display('Type /shield yourself to review tool changes.')
    const io = {
      ...filesystem({
        exists: path => $.fs.exists(path), read: path => $.fs.read(path),
        stat: path => $.fs.stat(path, { resolve: true }),
        write: (path, data, init) => $.fs.write(path, data, init),
        rename: (from, to) => $.fs.rename(from, to), remove: (path, init) => $.fs.remove(path, init),
      }),
      home: () => $.env.get('HOME'), envDir: () => $.env.get('AXIOM_SHIELD_PIN_DIR'), cwd: () => $.session.cwd(),
      ask: (question, choices) => $.ui.ask(question, choices), invalidate: () => $.ui.invalidate('tool.offer'),
    }
    try {
      const { directory } = await location(io)
      const store = makeStore(io, directory)
      return display(await reviewPending({ ...store, approve: (...args) => queue(() => store.approve(...args)) }, io))
    } catch (error) {
      return display(error instanceof StoreError ? error.message : 'Axiom Shield could not finish review. Check the pin store before retrying.')
    }
  })
}
