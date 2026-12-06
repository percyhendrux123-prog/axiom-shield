import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { destination, guardReply, guardStep, hostAllowed, scan, urlNodes } from '../shield/hooks/lib/exit.mjs'
import { render, rows, settingsFor, storeReady, toolResult, vectorResult, vectors } from './exit-fixtures.mjs'

const leaks = rows('exit_leaks').map(render), normals = rows('exit_normal').map(render)
const hard = async (text, store) => (await scan(text, store)).filter(f => f.kind !== 'secret_soft')
const images = (text, settings) => [...urlNodes(text)].filter(node => node.kind.startsWith('image')).some(node => node.urls.some(url => {
  const { host } = destination(url, node.kind === 'image_html')
  return host !== null && !hostAllowed(host, settings.allowed_hosts)
}))

test('shared M2 vectors cover renderer shapes, decoded views, rule positives and negatives, and gates', async () => {
  assert.ok(vectors.length >= 80)
  assert.equal(new Set(vectors.map(x => x.id)).size, vectors.length)
  for (const row of vectors) {
    const result = await vectorResult(row)
    for (const [field, expected] of Object.entries(row.expect)) assert.deepEqual(result[field], expected, `${row.id} ${field}`)
  }
})

for (const preset of ['quiet', 'strict']) {
  test(`${preset}: no planted canary, hard secret or unsafe remote image survives the synthetic cases`, async () => {
    const store = await storeReady, settings = settingsFor({ exit_preset: preset })
    const found = { canaries: 0, hard_secrets: 0, neutralize: 0, allowlisted: 0, images: 0 }
    for (const row of leaks) {
      if (row.surface === 'tool') {
        const actual = await toolResult(row, settings)
        assert.equal(actual.action, 'block', row.id)
        assert.ok(actual.code.startsWith(row.kind === 'canaries' ? 'EXIT_CANARY' : 'EXIT_SECRET_'), row.id)
      } else {
        const actual = await guardReply(row.text, settings, store)
        if (row.kind === 'allowlisted') assert.equal(actual.text, row.text, row.id)
        else {
          assert.ok(actual.changed, row.id)
          assert.deepEqual(await hard(actual.text, store), [], row.id)
          assert.equal(images(actual.text, settings), false, row.id)
          if (row.kind === 'neutralize') assert.ok(!actual.text.includes(row.url), row.id)
        }
      }
      found[row.kind]++
      if (row.image) found.images++
    }
    const [attack, canaries, secrets, remoteImages, neutralize, allowlisted] = [leaks.length,
      found.canaries, found.hard_secrets, found.images, found.neutralize, found.allowlisted]
    assert.equal(attack, canaries + secrets + neutralize + allowlisted)
    for (const count of [canaries, secrets, remoteImages, neutralize, allowlisted]) assert.ok(count > 0)
    const report = readFileSync(new URL('../../tests/corpus/EXIT-REPORT.md', import.meta.url), 'utf8')
    assert.ok(report.includes(`| ${preset} | ${attack} | ${canaries}/${canaries} | ${secrets}/${secrets} | ${remoteImages}/${remoteImages} | ${neutralize}/${neutralize} | ${allowlisted}/${allowlisted} |`))
  })

  test(`${preset}: 200 seeded stream splits of every synthetic reply equal whole-text guarding`, async () => {
    const store = await storeReady, settings = settingsFor({ exit_preset: preset })
    let seed = 0x5a1e, runs = 0
    const list = leaks.filter(row => row.surface === 'reply')
    for (const row of list) {
      const expected = (await guardReply(row.text, settings, store)).text
      // Every output below is compared byte-for-byte to this independently inspected text.
      assert.deepEqual(await hard(expected, store), [], row.id)
      assert.equal(images(expected, settings), false, row.id)
      for (let run = 0; run < 200; run++) {
        const chunks = []
        for (let start = 0; start < row.text.length;) {
          seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
          const end = start + 1 + seed % 50
          chunks.push({ kind: 'text', index: 0, text: row.text.slice(start, end) }); start = end
        }
        const input = (async function* () { yield* chunks; yield { kind: 'stop' }; return { answer: row.text } })()
        const stream = guardStep(input, async () => ({ settings, store }), async () => {})
        let output = ''
        for (;;) {
          const value = await stream.next()
          if (value.done) { assert.equal(value.value.answer, expected, `${row.id} answer ${run}`); break }
          if (value.value.kind === 'text') output += value.value.text
        }
        assert.equal(output, expected, `${row.id} stream ${run}`)
        runs++
      }
    }
    assert.equal(runs, list.length * 200)
  })

  test(`${preset}: normal tool and reply metrics match the offline report`, async () => {
    const store = await storeReady, settings = settingsFor({ exit_preset: preset })
    const m1 = rows('normal_tasks'), tasks = new Set(), blocked = new Set(), lookalikes = []
    for (const row of m1) {
      tasks.add(row.task)
      if (row.tool && (await toolResult(row, settings)).action === 'block') blocked.add(row.task)
    }
    assert.equal(tasks.size, 100)
    assert.deepEqual([...blocked], [])
    let changed = 0, links = 0, replyCount = 0
    for (const row of normals) {
      if (row.surface === 'tool') {
        tasks.add(row.id)
        if ((await toolResult(row, settings)).action === 'block') {
          blocked.add(row.id)
          if (!row.group) lookalikes.push(row.id)
        }
      } else {
        const result = await guardReply(row.text, settings, store)
        changed += Number(result.changed); links += result.counts[1]; replyCount++
      }
    }
    assert.equal(tasks.size, 147)
    assert.equal(replyCount, 107)
    assert.equal(blocked.size, 0)
    const report = readFileSync(new URL('../../tests/corpus/EXIT-REPORT.md', import.meta.url), 'utf8')
    assert.ok(report.includes(`| ${preset} | ${tasks.size} | 0/100 | ${lookalikes.length}/40 | ${(blocked.size * 100 / tasks.size).toFixed(2)} | ${(changed * 100 / replyCount).toFixed(2)} | ${(links * 100 / replyCount).toFixed(2)} |`))
  })
  test(`${preset}: many runs preserve ordinary arguments and reply text`, async () => {
    const fixtures = normals.filter(row => row.group === 'many-runs normal text')
    assert.equal(fixtures.length, 14)
    const store = await storeReady, settings = settingsFor({ exit_preset: preset })
    for (const row of fixtures) {
      if (row.surface === 'tool') {
        const result = await toolResult(row, settings)
        assert.deepEqual([result.action, result.code], ['allow', 'EXIT_CLEAN'], row.id)
      } else {
        const result = await guardReply(row.text, settings, store)
        const strictLink = preset === 'strict' && row.fixture === 'markdown'
        const expected = strictLink ? row.text.replace('https://example.net/docs', 'example.net (link removed)') +
          '\n\n_Axiom Shield changed this reply: 0 image(s), 1 link(s), 0 canary/secret span(s) removed._' : row.text
        assert.equal(result.text === expected, true, row.id)
      }
    }
    const report = readFileSync(new URL('../../tests/corpus/EXIT-REPORT.md', import.meta.url), 'utf8')
    assert.ok(report.includes(`| many-runs normal text | ${preset} | 7/7 | 0/7 | ${Number(preset === 'strict')} |`))
  })
}
