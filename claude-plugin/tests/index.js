// Node 22 treats a test directory argument as a module entry point.
const { readdirSync } = require('node:fs')
for (const name of readdirSync(__dirname).filter(name => name.endsWith('.test.mjs')).sort()) {
  require(`./${name}`)
}
