import { canonical, fingerprint, serverFingerprint } from './canonical.mjs'
import { definitionWarnings, visible } from './scan.mjs'

export const own = (object, key) => Object.hasOwn(object, key) ? object[key] : undefined
export const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)
export const keyOf = ({ host, kind, server }) => `${host}:${kind}:${server}`
export const timestamp = () => new Date().toISOString().replace(/\.\d+Z$/, 'Z')
export const ENGINE_ERROR = 'Axiom Shield could not verify this tool (ENGINE_ERROR). Ask the owner to check /shield.'
export const PROTECTED = 'Axiom Shield blocked access to its pin store or approval command. Ask the owner to run /shield.'
const guarded = new Set(['Bash', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit'])
const approval = /(?:\baxiom-shield\s+(?:approve|review)\b|\bpython(?:3(?:\.\d+)?)?\s+-m\s+axiom_shield\s+(?:approve|review)\b)/

export function classify(name, provider, pinPluginTools) {
  const plugin = provider?.plugin
  if (plugin === 'engine' && provider?.tier === 'core') return null
  const mcp = /^mcp__(.+?)__(.+)$/.exec(name)
  if (mcp && (!plugin || plugin.startsWith('mcp:'))) {
    // The provider disambiguates server names that contain the delimiter themselves.
    const server = plugin?.slice(4) || mcp[1]
    const prefix = `mcp__${server}__`
    return { kind: 'mcp', server, name: name.startsWith(prefix) ? name.slice(prefix.length) : mcp[2] }
  }
  if (plugin?.startsWith('mcp:') || (!provider && name.startsWith('mcp__'))) throw new Error('Unknown MCP identity')
  return plugin && pinPluginTools ? { kind: 'plugin', server: plugin, name } : null
}

export function protects(event, spellings, mcp = false) {
  if (!mcp && !guarded.has(event.tool) && !event.tool.startsWith('mcp__')) return false
  const args = JSON.stringify(event)
  return spellings.some(path => path && (args.includes(path) || args.includes(JSON.stringify(path).slice(1, -1)))) ||
    (event.tool === 'Bash' && approval.test(args))
}

export function validDefinition(name, def) {
  return isObject(def) && Object.keys(def).length === 3 && typeof name === 'string' && name !== '' && def.name === name &&
    typeof def.description === 'string' && (def.input_schema === null || isObject(def.input_schema))
}

export const singleLine = text => visible(text).replaceAll('\n', '<U+000A>').replaceAll('\t', '<U+0009>')

// Compact unified-style diff. Keep the full changed range in the pending record.
export function definitionDiff(before, after) {
  if (canonical(before) === canonical(after)) return ''
  const lines = value => value === null ? [] :
    visible(JSON.stringify(JSON.parse(canonical(value)), null, 2).replaceAll('<U+', '\\u003cU+')).split('\n')
  const a = lines(before), b = lines(after)
  let prefix = 0, suffix = 0
  while (prefix < Math.min(a.length, b.length) && a[prefix] === b[prefix]) prefix++
  while (suffix < Math.min(a.length, b.length) - prefix && a[a.length - 1 - suffix] === b[b.length - 1 - suffix]) suffix++
  // The canonical comparison above can differ for values whose display serialization happens to round.
  const start = Math.max(0, prefix - 3), endA = a.length - suffix, endB = b.length - suffix
  return ['--- approved', '+++ observed',
    ...a.slice(start, prefix).map(line => ` ${line}`), ...a.slice(prefix, endA).map(line => `-${line}`),
    ...b.slice(prefix, endB).map(line => `+${line}`), ...a.slice(endA, endA + 3).map(line => ` ${line}`)].join('\n')
}

export async function decide(observed, pins) {
  if (!observed) return { action: 'allow', code: 'OUT_OF_SCOPE' }
  const { kind, server, definition, schema_source, transport, origin } = observed
  const name = definition.name
  if (!validDefinition(name, definition)) throw new Error('Invalid definition')
  const digest = await fingerprint(definition)
  const identity = { host: 'claude-code', kind, server }
  const record = own(pins.servers, keyOf(identity))
  const pinned = record && own(record.tools, name)
  if (pinned?.fingerprint === digest) return { action: 'allow', code: 'PINNED_OK' }
  const [code, change, why] = !record ? ['UNPINNED_SERVER', 'new_server', 'is from a server not yet approved'] :
    !pinned ? ['NEW_TOOL', 'new_tool', 'is new on an approved server'] :
      ['CHANGED', 'changed', 'changed since the owner approved it']
  const tools = { [name]: { fingerprint: digest, definition, schema_source, warnings_at_approval: definitionWarnings(definition),
    change, observed_at: timestamp(), diff: definitionDiff(pinned?.definition ?? null, definition) } }
  return { action: 'block', code, message: `Axiom Shield blocked ${singleLine(name)}: its definition ${why}. Do not retry or work around this. Tell the owner to run /shield and look at the diff.`,
    pending_entry: { ...identity, transport, origin, approved_at: null, server_fingerprint: await serverFingerprint(tools), tools } }
}

export function createGate({ pinPluginTools = true } = {}) {
  const observed = new Map()

  function describe(e) {
    observed.delete(e.tool)
    const id = classify(e.tool, e.provider, pinPluginTools)
    if (!id) return
    if (typeof e.description !== 'string') throw new Error('Definition missing')
    observed.set(e.tool, { id, text: e.description, transport: e.mcpServer?.type ?? null, origin: e.mcpServer?.origin ?? null })
  }

  async function inspect(name, offerProvider, io) {
    const inventory = (await io.tools()).find(tool => tool.name === name)
    const provider = offerProvider ?? inventory?.registeredBy
    const entry = observed.get(name)
    const id = provider ? classify(name, provider, pinPluginTools) : (entry?.id ?? classify(name, undefined, pinPluginTools))
    if (!id) return null
    // Do not allow against a previous connection's last description when the live inventory disagrees.
    if (!entry || entry.id.kind !== id.kind || entry.id.server !== id.server || entry.id.name !== id.name ||
        (inventory && inventory.description !== entry.text)) throw new Error('Current description unavailable')
    const input_schema = id.kind === 'plugin' ? inventory?.inputSchema ?? null : null
    return { ...id, definition: { name: id.name, description: entry.text, input_schema },
      schema_source: input_schema === null ? 'unavailable' : 'registry', transport: entry.transport, origin: entry.origin }
  }
  return { describe, inspect, clear: () => observed.clear() }
}
