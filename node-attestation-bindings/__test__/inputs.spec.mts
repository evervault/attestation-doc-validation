// Input-handling tests. They do not depend on the clock, so they also run on
// platforms where libfaketime is not available (macOS, Windows).
//
// The security property: bad or unexpected input must never attest. Throwing
// and returning false both count as rejecting. napi-rs v2 returned false for a
// non-Buffer argument and v3 throws, so the tests accept either.
import test from 'ava'

import { asOffsetView, loadBindings, loadValidFixture, outcome, type Pcrs } from './helpers.js'

const { attestEnclave } = loadBindings()
const fx = loadValidFixture()

// Call through an untyped reference, to model plain-JS callers.
const attestUntyped = attestEnclave as unknown as (...args: unknown[]) => unknown

test('exports attestEnclave as a function', (t) => {
  t.is(typeof attestEnclave, 'function')
})

const badBuffers: ReadonlyArray<[string, unknown]> = [
  ['undefined', undefined],
  ['null', null],
  ['a string', 'not a buffer'],
  ['a base64 string of the real value', fx.cert.toString('base64')],
  ['a number', 42],
  ['a plain object', {}],
  ['an array of bytes', Array.from(fx.cert.subarray(0, 16))],
  ['an ArrayBuffer', new ArrayBuffer(16)],
  ['an empty Buffer', Buffer.alloc(0)],
  ['random bytes', Buffer.from(Array.from({ length: 512 }, (_, i) => (i * 7919) & 0xff))],
]

for (const [label, value] of badBuffers) {
  test(`never attests when the cert is ${label}`, (t) => {
    t.not(outcome(() => attestUntyped(value, [fx.pcrs], fx.attestationDoc)), 'true')
  })

  test(`never attests when the attestation doc is ${label}`, (t) => {
    t.not(outcome(() => attestUntyped(fx.cert, [fx.pcrs], value)), 'true')
  })
}

const badPcrLists: ReadonlyArray<[string, unknown]> = [
  ['undefined', undefined],
  ['null', null],
  ['a single PCR object instead of a list', fx.pcrs],
  ['a list containing a string', ['pcr0']],
  ['a list containing null', [null]],
  ['a PCR set with a numeric value', [{ ...fx.pcrs, pcr0: 0 }]],
  ['a PCR set with a Buffer value', [{ ...fx.pcrs, pcr0: Buffer.from(fx.pcrs.pcr0, 'hex') }]],
]

for (const [label, value] of badPcrLists) {
  test(`never attests a garbage cert when the PCR list is ${label}`, (t) => {
    // Pair a bad PCR list with an invalid doc, so only the binding layer decides.
    t.not(outcome(() => attestUntyped(Buffer.from('x'), value, Buffer.from('y'))), 'true')
  })
}

test('missing arguments never attest', (t) => {
  t.not(outcome(() => attestUntyped()), 'true')
  t.not(outcome(() => attestUntyped(fx.cert)), 'true')
  t.not(outcome(() => attestUntyped(fx.cert, [fx.pcrs])), 'true')
})

test('does not modify the input Buffers', (t) => {
  const cert = Buffer.from(fx.cert)
  const doc = Buffer.from(fx.attestationDoc)
  const pcrs: Pcrs = { ...fx.pcrs }
  attestEnclave(cert, [pcrs], doc)
  t.true(cert.equals(fx.cert), 'cert bytes changed')
  t.true(doc.equals(fx.attestationDoc), 'attestation doc bytes changed')
  t.deepEqual(pcrs, fx.pcrs, 'PCR object changed')
})

test('a Buffer view at an offset gives the same answer as a plain Buffer', (t) => {
  const plain = attestEnclave(fx.cert, [fx.pcrs], fx.attestationDoc)
  const viewed = attestEnclave(asOffsetView(fx.cert), [fx.pcrs], asOffsetView(fx.attestationDoc))
  t.is(viewed, plain)
})

test('survives many calls with garbage input', (t) => {
  for (let i = 0; i < 300; i++) {
    const junk = Buffer.alloc(i % 300, i & 0xff)
    if (outcome(() => attestEnclave(junk, [fx.pcrs], junk)) === 'true') {
      t.fail(`garbage input attested on iteration ${i}`)
      return
    }
  }
  t.pass()
})

// Characterization: PCR values must be strings or left out. This matches 1.0.1
// (napi-rs 2), so callers that pass null keep failing closed, not open.
test('characterization: a null PCR value throws', (t) => {
  t.throws(() => attestUntyped(fx.cert, [{ ...fx.pcrs, pcr0: null }], fx.attestationDoc))
})

test('characterization: an undefined PCR value is treated as not given', (t) => {
  const withUndefined = attestUntyped(fx.cert, [{ ...fx.pcrs, pcr0: undefined }], fx.attestationDoc)
  const { pcr0: _omitted, ...withoutPcr0 } = fx.pcrs
  t.is(withUndefined, attestEnclave(fx.cert, [withoutPcr0], fx.attestationDoc))
})
