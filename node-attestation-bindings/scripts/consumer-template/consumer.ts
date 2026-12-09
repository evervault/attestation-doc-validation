// Type-checked (not run) by scripts/pack-smoke.ts against the published index.d.ts.
import { attestEnclave, type NodePcRs } from '@evervault/attestation-bindings'

const pcrs: NodePcRs[] = [{ pcr0: '00', pcr8: '00' }]
const ok: boolean = attestEnclave(Buffer.alloc(0), pcrs, Buffer.alloc(0))
void ok

// @ts-expect-error the cert must be a Buffer
attestEnclave('cert', pcrs, Buffer.alloc(0))
