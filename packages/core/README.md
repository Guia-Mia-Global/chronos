# @guiamia/chronos-core

TypeScript SDK for GMG Chronos: encrypt data so that nobody, its author included, can decrypt it before a chosen
date. Works in Node 22+ and in the browser.

* Time lock: identity-based encryption (Boneh-Franklin) on BLS12-381 to a future round of a threshold-BLS beacon
  network, optionally across `t` of `n` networks.
* Recipients: any of N, or m-of-n with Shamir sharing. Key slots use X-Wing (X25519 + ML-KEM-768).
* Commitments for on-chain registration, sealed bids, and the EIP-2537 encodings the contracts need.

> **Experimental, not audited.** The time lock is not post-quantum; the recipient key slots are.

```bash
npm install @guiamia/chronos-core
```

```ts
import { generateIdentity, sealCapsule, openCapsule } from "@guiamia/chronos-core";

const jury = generateIdentity("jury");
const { capsule } = await sealCapsule({
  data: new TextEncoder().encode("Tender offer"),
  unlockAt: new Date("2027-03-01T12:00:00Z"),
  recipients: [jury.pqPublicKey],
});

// After the date: fetches the beacon of the round from public relays and verifies it locally.
const { data } = await openCapsule(capsule, { identities: [jury] });
```

Sealing is offline. Opening before the date throws a `ChronosError` with code `LOCKED`.

Source code, [protocol specification](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/PROTOCOL.md) and [threat model](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/THREAT_MODEL.md): [github.com/Guia-Mia-Global/chronos](https://github.com/Guia-Mia-Global/chronos).

## License

MIT
