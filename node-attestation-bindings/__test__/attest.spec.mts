// Attestation behaviour tests. They need the clock faked to 2023-09-18 (see
// `cargo make test`), because the fixture cert and attestation doc have expired.
//
// Every negative test below is only meaningful while the positive control
// passes. If the control fails, fix the clock first.
import test from 'ava'

import {
  PCR_KEYS,
  asOffsetView,
  derToPem,
  flipByte,
  flipHex,
  loadBindings,
  loadOtherCert,
  loadSpecs,
  loadValidFixture,
  type Pcrs,
} from './helpers.js'

const { attestEnclave } = loadBindings()
const fx = loadValidFixture()

test.serial('positive control: valid cert, doc and PCRs attest', (t) => {
  t.true(
    attestEnclave(fx.cert, [fx.pcrs], fx.attestationDoc),
    'The known-good fixture failed. Check that the clock is faked to 2023-09-18 (libfaketime); ' +
      'without it every negative test in this file passes for the wrong reason.',
  )
})

for (const spec of loadSpecs('ga')) {
  test(`spec corpus: ${spec.name}`, (t) => {
    t.is(attestEnclave(spec.cert, [spec.pcrs], spec.attestationDoc), spec.expected)
  })
}

// --- PCR matching ---------------------------------------------------------

for (const key of PCR_KEYS) {
  test(`rejects a wrong ${key}`, (t) => {
    const pcrs = { ...fx.pcrs, [key]: flipHex(fx.pcrs[key]) }
    t.false(attestEnclave(fx.cert, [pcrs], fx.attestationDoc))
  })

  test(`accepts when only ${key} is given and it matches`, (t) => {
    t.true(attestEnclave(fx.cert, [{ [key]: fx.pcrs[key] }], fx.attestationDoc))
  })

  test(`rejects when only ${key} is given and it does not match`, (t) => {
    t.false(attestEnclave(fx.cert, [{ [key]: flipHex(fx.pcrs[key]) }], fx.attestationDoc))
  })
}

test('rejects a PCR value with extra characters', (t) => {
  t.false(attestEnclave(fx.cert, [{ ...fx.pcrs, pcr0: `${fx.pcrs.pcr0}00` }], fx.attestationDoc))
})

test('rejects a PCR value that is too short', (t) => {
  t.false(attestEnclave(fx.cert, [{ ...fx.pcrs, pcr0: fx.pcrs.pcr0.slice(2) }], fx.attestationDoc))
})

test('rejects an empty-string PCR value', (t) => {
  t.false(attestEnclave(fx.cert, [{ ...fx.pcrs, pcr8: '' }], fx.attestationDoc))
})

test('accepts when any PCR set in the list matches', (t) => {
  const wrong: Pcrs = { ...fx.pcrs, pcr0: flipHex(fx.pcrs.pcr0) }
  t.true(attestEnclave(fx.cert, [wrong, fx.pcrs], fx.attestationDoc))
  t.true(attestEnclave(fx.cert, [fx.pcrs, wrong], fx.attestationDoc))
})

test('rejects when no PCR set in the list matches', (t) => {
  const wrong0: Pcrs = { ...fx.pcrs, pcr0: flipHex(fx.pcrs.pcr0) }
  const wrong8: Pcrs = { ...fx.pcrs, pcr8: flipHex(fx.pcrs.pcr8) }
  t.false(attestEnclave(fx.cert, [wrong0, wrong8], fx.attestationDoc))
})

test('ignores hashAlgorithm and unknown keys on a PCR set', (t) => {
  const pcrs = { ...fx.pcrs, hashAlgorithm: 'Sha384 { ... }', unexpected: 'ignored' } as Pcrs
  t.true(attestEnclave(fx.cert, [pcrs], fx.attestationDoc))
})

// Characterization tests: they pin current behaviour so that a change to it is
// deliberate. They do not claim the behaviour is ideal.

test('characterization: an empty PCR list skips the PCR check', (t) => {
  t.true(attestEnclave(fx.cert, [], fx.attestationDoc))
})

test('characterization: a PCR set with no values skips the PCR check', (t) => {
  t.true(attestEnclave(fx.cert, [{}], fx.attestationDoc))
})

// --- Attestation doc integrity --------------------------------------------

for (const position of ['start', 'middle', 'end'] as const) {
  test(`rejects an attestation doc with a byte flipped at the ${position}`, (t) => {
    const doc = fx.attestationDoc
    const index = position === 'start' ? 0 : position === 'middle' ? doc.length >> 1 : doc.length - 1
    t.false(attestEnclave(fx.cert, [fx.pcrs], flipByte(doc, index)))
  })
}

test('rejects a truncated attestation doc', (t) => {
  const doc = fx.attestationDoc
  t.false(attestEnclave(fx.cert, [fx.pcrs], doc.subarray(0, doc.length - 1)))
  t.false(attestEnclave(fx.cert, [fx.pcrs], doc.subarray(0, doc.length >> 1)))
})

test('rejects an attestation doc with trailing bytes', (t) => {
  const doc = Buffer.concat([fx.attestationDoc, Buffer.from([0])])
  t.not(attestEnclave(fx.cert, [fx.pcrs], doc), true, 'trailing garbage after the COSE structure must not attest')
})

test('rejects an empty attestation doc', (t) => {
  t.false(attestEnclave(fx.cert, [fx.pcrs], Buffer.alloc(0)))
})

test('rejects an attestation doc passed as base64 text instead of bytes', (t) => {
  t.false(attestEnclave(fx.cert, [fx.pcrs], Buffer.from(fx.attestationDoc.toString('base64'))))
})

// --- Cert binding ---------------------------------------------------------

test('rejects a cert that does not embed this attestation doc', (t) => {
  t.false(attestEnclave(loadOtherCert(), [fx.pcrs], fx.attestationDoc))
})

test('rejects a truncated cert', (t) => {
  t.false(attestEnclave(fx.cert.subarray(0, fx.cert.length - 1), [fx.pcrs], fx.attestationDoc))
})

test('rejects an empty cert', (t) => {
  t.false(attestEnclave(Buffer.alloc(0), [fx.pcrs], fx.attestationDoc))
})

test('characterization: a PEM-encoded cert is rejected (DER only)', (t) => {
  t.false(attestEnclave(Buffer.from(derToPem(fx.cert)), [fx.pcrs], fx.attestationDoc))
})

// attestEnclave checks that the attestation doc is bound to the cert. It does not
// verify the cert's own signature: callers run it from checkServerIdentity, after
// TLS has validated the chain. The signature is the last field of the DER.
test("characterization: the cert's own signature is not verified here", (t) => {
  t.true(attestEnclave(flipByte(fx.cert, fx.cert.length - 1), [fx.pcrs], fx.attestationDoc))
})

// --- Buffer marshalling ---------------------------------------------------

test('reads Buffers that are views at a non-zero offset into a larger ArrayBuffer', (t) => {
  t.true(attestEnclave(asOffsetView(fx.cert), [fx.pcrs], asOffsetView(fx.attestationDoc)))
})

test('gives the same answer across many calls', (t) => {
  for (let i = 0; i < 200; i++) {
    if (attestEnclave(fx.cert, [fx.pcrs], fx.attestationDoc) !== true) {
      t.fail(`call ${i} did not attest`)
      return
    }
  }
  t.pass()
})
