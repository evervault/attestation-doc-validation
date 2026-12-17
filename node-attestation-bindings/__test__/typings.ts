// Compile-time checks on the generated index.d.ts. `pnpm run typecheck` (part of
// `pnpm test`) fails if a regenerated index.d.ts changes the public types in a
// way that breaks TypeScript consumers. This file is never run.
import type { NodePcRs, attestEnclave as AttestEnclave } from '../index'

declare const attestEnclave: typeof AttestEnclave
declare const cert: Buffer
declare const doc: Buffer

const pcrs: NodePcRs = { pcr0: 'a', pcr1: 'b', pcr2: 'c', pcr8: 'd', hashAlgorithm: 'sha384' }
const partial: NodePcRs = { pcr8: 'd' }
const empty: NodePcRs = {}

const result: boolean = attestEnclave(cert, [pcrs, partial, empty], doc)
void result

// @ts-expect-error the cert must be a Buffer, not a string
attestEnclave('cert', [pcrs], doc)
// @ts-expect-error the attestation doc must be a Buffer, not a string
attestEnclave(cert, [pcrs], 'doc')
// @ts-expect-error the PCRs must be a list
attestEnclave(cert, pcrs, doc)
// @ts-expect-error PCR values are hex strings
attestEnclave(cert, [{ pcr0: 0 }], doc)
// @ts-expect-error all three arguments are required
attestEnclave(cert, [pcrs])
