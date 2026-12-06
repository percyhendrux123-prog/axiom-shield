import { createGate, decide, ENGINE_ERROR, PROTECTED, protects } from './lib/gate.mjs'
import { makeStore, pinPaths, reviewPending, StoreError } from './lib/store.mjs'
import { appendTaintLog, loadTaintSettings, makeTaintHooks } from './lib/taint.mjs'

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
    replace: async (path, contents) => {
      const suffix = Array.from(crypto.getRandomValues(new Uint32Array(4)), x => x.toString(16).padStart(8, '0')).join('')
      const temp = `${path}.shield-${suffix}`
      const created = await write(temp, contents, { ifVersion: 0 })
      if (!created.isSet) throw new Error('Shield temporary file already exists')
      try { await rename(temp, path) }
      catch (error) { await remove(temp, { ifVersion: created.version }); throw error }
    },
  }
}

function hookIo($) {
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
  }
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
  let settings
  try { settings = loadTaintSettings(options) }
  catch {
    console.warn('Axiom Shield: invalid taint configuration; using strict/session.')
    settings = loadTaintSettings({ taint_scope: 'session' })
  }
  const pinning = settings.modules.includes('pinning')
  const taint = settings.modules.includes('taint') ? makeTaintHooks(settings, (io, row) => queue(async () => {
    const { directory } = await location(io)
    await appendTaintLog(io, directory, row)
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
  on('tool.call', async ($, e, next) => enforceHook(state, false, $, e, taint ? value => taint.observe(hookIo($), value, next) : next))
    .catch(($, e, next) => next.called ? next(e) : { deny: ENGINE_ERROR })

  if (taint) {
    on('turn.start', async ($, e, next) => { await taint.turn(hookIo($), e); return next(e) })
    on('tool.check', async ($, e, next) => {
      const decided = await next(e)
      if (decided?.decision === 'deny') {
        try { return await taint.check(hookIo($), e, decided) }
        catch { return decided }
      }
      const pin = await enforceHook(state, false, $, e, () => null)
      if (pin?.deny) return { decision: 'deny', reason: pin.deny }
      return taint.check(hookIo($), e, decided)
    }).catch(async ($, e, next) => {
      if (next.called) try {
        const decided = await next(e)
        if (decided?.decision === 'deny') return decided
      } catch { /* The downstream result is unavailable. */ }
      return { decision: 'ask', decider: 'person' }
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
