// Loaded by scripts/pack-smoke.ts from an empty consumer project.
const assert = require('node:assert/strict')
const bindings = require('@evervault/attestation-bindings')

assert.equal(typeof bindings.attestEnclave, 'function', 'attestEnclave is not exported')
assert.notEqual(bindings.attestEnclave(Buffer.from('x'), [], Buffer.from('y')), true, 'garbage input attested')
console.log('require(): ok')
