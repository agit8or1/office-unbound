import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const read = (name) => JSON.parse(readFileSync(new URL('../' + name, import.meta.url), 'utf8'))

test('Vue retains the JS compiler API and the native CLI is separately pinned', () => {
  const { packages } = read('package-lock.json')
  const compiler = packages['node_modules/typescript']
  const native = packages['node_modules/typescript-native']
  assert.match(compiler.version, /^6[.]0[.]/)
  assert.equal(native.name, 'typescript')
  assert.match(native.version, /^7[.]/)
  assert.equal(read('package.json').devDependencies['typescript-native'], 'npm:typescript@' + native.version)
  assert.equal(native.bin.tsc, 'bin/tsc')
  assert.ok(Object.keys(native.optionalDependencies).length > 0)
  for (const name of Object.keys(native.optionalDependencies)) {
    const platform = packages['node_modules/' + name]
    assert.equal(platform.version, native.version)
    assert.match(platform.integrity, /^sha512-/)
  }
})
