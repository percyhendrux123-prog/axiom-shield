// Version 1 canonical JSON. No Node APIs: this also runs in the mod runtime.
export function codePointOrder(a, b) {
  const x = [...a], y = [...b]
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const delta = x[i].codePointAt(0) - y[i].codePointAt(0)
    if (delta) return delta
  }
  return x.length - y.length
}

function string(text) {
  for (const char of text) {
    const cp = char.codePointAt(0)
    if (cp >= 0xd800 && cp <= 0xdfff) throw new TypeError('Invalid Unicode scalar')
  }
  return JSON.stringify(text)
}

export function canonical(value) {
  if (value === null || typeof value === 'boolean') return String(value)
  if (typeof value === 'string') return string(value)
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Non-finite JSON number')
    if (Number.isInteger(value)) return BigInt(value).toString()
    if (Math.abs(value) >= 1e-4) return String(value)
    return value.toExponential().replace(/e-(\d)$/, 'e-0$1')
  }
  if (Array.isArray(value)) return `[${Array.from(value, canonical).join(',')}]`
  if (value && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return `{${Object.keys(value).sort(codePointOrder).map(k => `${string(k)}:${canonical(value[k])}`).join(',')}}`
  }
  throw new TypeError('Not a JSON value')
}

export async function fingerprint(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(value)))
  return `sha256:${Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')}`
}

export const serverFingerprint = tools => fingerprint(Object.keys(tools).sort(codePointOrder).map(n => [n, tools[n].fingerprint]))
