// Named ESM import of the CommonJS entry point. This relies on Node's static
// analysis of index.js, which a loader regeneration can break.
import assert from 'node:assert/strict'
import { attestEnclave } from '@evervault/attestation-bindings'

assert.equal(typeof attestEnclave, 'function', 'attestEnclave is not a named ESM export')
console.log('import: ok')
