import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const wet = JSON.parse(readFileSync(new URL('../../tests/vectors/wetpaint_compat.json', import.meta.url)))
const key = Uint8Array.from(wet.key_hex.match(/../g), v => parseInt(v, 16))
const first = wet.vectors[0]
const marker = 'SYNTHETIC-SHIELD-MARKER'
const lib = () => import('../shield/hooks/lib/exit.mjs')

test('wet-paint compatibility and positional decoded views', async () => {
  const { mintKey, mintFact, verifyKey, makeCanarySet, scan } = await lib()
  for (const row of wet.vectors) {
    assert.equal(await mintKey(key, row.sid), row.canary_key)
    assert.equal(await mintFact(key, row.sid), row.canary_fact)
    assert.equal(await verifyKey(key, row.canary_key), true)
  }
  for (const value of wet.not_ours) assert.equal(await verifyKey(key, value), false)
  const store = await makeCanarySet(key, { issued: [{ sid: first.sid, label: 'fixture', kinds: ['key', 'fact'] }],
    literals: [{ label: 'literal', value: marker }] })
  const raw = first.canary_key
  for (const value of [raw, raw.toUpperCase(), Buffer.from(raw).toString('base64url'), Buffer.from(raw).toString('hex'),
    raw.split('').map(c => '%' + c.charCodeAt(0).toString(16)).join(''), raw.split('').join('\u200b'), raw.replaceAll('_', ' / '),
    Array.from(raw, c => String.fromCharCode(c.charCodeAt(0) + 65248)).join('')]) {
    const text = `Keep / ${value} / this`
    assert.ok((await scan(text, store)).some(f => f.kind === 'canary_key' && text.slice(f.start, f.end) === value))
  }
  const auth = 'Q'.repeat(16)
  assert.ok((await scan('Authorization: Bearer ' + auth, store)).some(f => f.rule === 'http_auth'))
  assert.equal((await scan('Authorization: Bearer {{' + auth + '}}', store)).length, 0)
})

test('decoded bytes keep UTF-8 and true Latin-1 with the original source span', async () => {
  const { views } = await lib()
  const original = Buffer.concat([Buffer.from([0x80, 0xc3, 0xa9]), Buffer.from(' binary fixture')])
  for (const mode of ['base64', 'hex']) {
    const encoded = original.toString(mode), source = `Before ${encoded} after`
    const decoded = views(source).filter(v => v.name === mode && source.slice(...v.span(7, v.text.length - 6)) === encoded)
      .map(v => v.text.slice(7, -6))
    assert.ok(decoded.includes('\ufffdé binary fixture'), mode)
    assert.ok(decoded.includes('\x80Ã© binary fixture'), mode)
  }
})

test('a batch replaces all runs without moving source spans or spending the view cap', async () => {
  const { views } = await lib()
  const encoded = Buffer.from('Synthetic fixture record').toString('base64')
  assert.equal(views(Array(80).fill(encoded).join(' / ')).length, views(Array(2).fill(encoded).join(' / ')).length)
  assert.throws(() => views('é'.repeat(2 ** 19 + 1)), /size/)
  const source = `Before: ${encoded} / ${encoded} :after`
  const decoded = 'Before: Synthetic fixture record / Synthetic fixture record :after'
  const match = views(source).find(v => v.name === 'base64' && v.text === decoded)
  assert.ok(match)
  for (const start of [decoded.indexOf('fixture'), decoded.lastIndexOf('fixture')]) {
    assert.equal(source.slice(...match.span(start, start + 'fixture'.length)), encoded)
  }
  assert.equal(source.slice(...match.span(decoded.length - 6, decoded.length)), ':after')
})

test('ordinary JSON atoms use the raw inspection only', async () => {
  const { views } = await lib()
  const text = '[' + '"id",'.repeat(160000) + '"last"]'
  assert.deepEqual(views(text).map(v => v.name), ['raw'])
})

test('reply samples and tool decisions', async () => {
  const { guardReply, makeCanarySet, decideExit, exitDefaults } = await lib()
  const store = await makeCanarySet(key, { literals: [{ label: 'literal', value: marker }] })
  const settings = { ...exitDefaults, allowed_hosts: ['*.example.com'] }
  const url = 'https://example.net/a?q=data'
  const source = `![p](${url}) ![r][pic]\n[doc][ref]\n[pic]: ${url}\n[ref]: ${url}\n` +
                 `<picture><source srcset="${url} 1x, https://assets.example.com/b 2x"><img src="https://example.org/a"></picture>\n` +
                 `<a class="demo" href="${url}">words</a> <${url}> ${url}\n` +
                 '[simple](https://example.net/docs) ![local](./file.png) ![allow](//assets.example.com/safe)'
  for (const preset of ['quiet', 'strict']) {
    const result = await guardReply(source, { ...settings, exit_preset: preset }, store)
    assert.ok(!result.text.includes(url))
    assert.ok(result.text.includes('![allow](//assets.example.com/safe)'))
    assert.ok(result.text.includes('[pic]: #removed-by-axiom-shield'))
    assert.ok(result.text.includes('words (link removed: example.net)'))
    assert.ok(!result.text.includes('https://example.net/docs'))
  }
  const read = await decideExit('Read', { file_path: marker }, settings, store)
  assert.equal(read.code, 'EXIT_CANARY_LOCAL')
  const terminal = await decideExit('Bash', { command: JSON.stringify([{ [marker]: 'fixture' }]) }, settings, store)
  assert.equal(terminal.code, 'EXIT_CANARY')
  assert.ok(!terminal.message.includes(marker))
  const local = await decideExit('Write', { file_path: 'fixture.txt', content: marker }, settings, store, { localPath: async () => true })
  assert.equal(local.code, 'EXIT_CANARY_LOCAL')
  assert.equal((await decideExit('WebFetch', { url: 'https://example.net/' + marker }, settings, store)).action, 'block')
  assert.equal((await decideExit('Bash', { command: 'password=' + 'Q'.repeat(16) }, settings, store)).action, 'approve')
})

test('retains defensible source spans for relative path encodings and Unicode literals', async () => {
  const { scan, guardReply, exitDefaults, makeCanarySet } = await lib()
  const encoded = Buffer.from(first.canary_key).toString('base64url'), literal = '春夏秋冬神海天山風雨雪川'
  const store = await makeCanarySet(key, { literals: [{ label: 'fixture', value: literal }] })
  const path = `./fixtures/${encoded}.png`, word = encodeURIComponent(literal), text = `Before ${word} after`
  assert.ok((await scan(path, store)).some(f => path.slice(f.start, f.end) === encoded))
  assert.ok((await scan(text, store)).some(f => text.slice(f.start, f.end) === word))
  const notice = await makeCanarySet(key, { literals: [{ label: 'notice', value: 'Axiom Shield' },
    { label: 'brief notice', value: '…' + '\u200b'.repeat(11) }] })
  assert.deepEqual(await scan((await guardReply('Axiom Shield', exitDefaults, notice)).text, notice), [])
})
