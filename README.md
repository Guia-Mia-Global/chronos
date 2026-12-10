# GMG Chronos

GMG Chronos encrypts data so that nobody, including its author, can decrypt it before a chosen date. The
decryption key is the signature that a committee of independent parties publishes for that date's round; until
the committee signs, the key does not exist.

* The time lock is identity-based encryption (Boneh-Franklin) on BLS12-381, implemented in this repository on
  top of the audited [noble](https://paulmillr.com/noble/) curve and cipher primitives. No third-party time-lock
  library is used.
* Any threshold-BLS committee can act as the clock, and a capsule can be locked to `t` of `n` independent
  networks. The public network quicknet works without configuration; you can also
  [run your own](#run-your-own-beacon-network).
* Access policies: public, any of N recipients, or m-of-n recipients who must cooperate. The date applies to all
  three. Recipient key slots are hybrid X25519 + ML-KEM-768 (X-Wing), so a capsule recorded today stays closed
  to non-recipients even against a future quantum computer. The time lock itself (BLS12-381) is not
  post-quantum; [PROTOCOL.md](docs/PROTOCOL.md#8-post-quantum-status) lists what is and what is not.
* Contracts for sealed-bid auctions, embargoed publication, game events and wills, with on-chain BLS
  verification of beacons (EIP-2537).
* No central server: sealing works offline, beacons are verified locally, any relay will do, and anyone can run
  the keeper that reveals on-chain.
* The on-chain commitment proves the content existed at the block where it was registered.

> **Status: experimental, not audited.** Use it for short horizons (days to months) and only for data whose
> early disclosure you can tolerate. Read the [threat model](docs/THREAT_MODEL.md) first.

## Layout

| Package | npm | What it is |
|---|---|---|
| [`packages/core`](packages/core) | `@guiamia/chronos-core` | TypeScript SDK (Node and browser): time lock, capsules, identities, Shamir, beacon client, commitments, sealed bids, EIP-2537 encodings |
| [`packages/cli`](packages/cli) | `@guiamia/chronos-cli` | `chronos` CLI: `keygen`, `passwd`, `seal`, `inspect`, `open`, `share`, `networks`, `round`, `beacon`, `bid` |
| [`packages/beacon`](packages/beacon) | `@guiamia/chronos-beacon` | `chronos-beacon`: key ceremony and node to run your own beacon network |
| [`packages/contracts`](packages/contracts) | `@guiamia/chronos-contracts` | Solidity (Hardhat 3): `BeaconOracle`, `ChronosRegistry`, `ChronosSealedBidAuction`, `ChronosWill` |
| [`packages/keeper`](packages/keeper) | `@guiamia/chronos-keeper` | Permissionless relayer: submits beacons and reveals public capsules and bids |
| [`apps/web`](apps/web) | not published | Web app (Vite + React) to seal, open and manage identities |
| [`docs/`](docs) | | [Protocol](docs/PROTOCOL.md) · [Threat model](docs/THREAT_MODEL.md) · [Design of the next version](docs/VISION.md) |

## Quick start

From npm:

```bash
npm install -g @guiamia/chronos-cli      # the chronos command
npm install @guiamia/chronos-core        # the SDK
```

From source:

```bash
pnpm install
pnpm build
pnpm test

alias chronos="node packages/cli/dist/index.js"
chronos keygen -o ana.key -l Ana            # asks for a passphrase; prints the recipient key chronospq1…
chronos keygen -o luis.key -l Luis
chronos seal letter.pdf --in 30d -t ana.key -t luis.key -m 2 --title "In a month" -s ana.key
chronos inspect letter.pdf.chronos
chronos open letter.pdf.chronos -k ana.key -k luis.key    # before the date → [LOCKED] (exit 3)

# Real end-to-end check (10 s)
chronos seal note.txt --in 10s -t ana.key && sleep 13 && chronos open note.txt.chronos -k ana.key -o -

# Any size: --detached streams the file instead of loading it in memory
chronos seal video.mp4 --in 7d --detached
```

Scripts can supply the passphrase with `CHRONOS_PASSPHRASE` or `--passphrase-file`.

### SDK

```ts
import { sealCapsule, openCapsule, generateIdentity } from "@guiamia/chronos-core";

const jury = generateIdentity("jury");
const { capsule } = await sealCapsule({
  data: new TextEncoder().encode("Tender offer"),
  unlockAt: new Date("2027-03-01T12:00:00Z"),
  recipients: [jury.pqPublicKey],   // recipient key: hybrid post-quantum slot
});
// … after the deadline:
const { data } = await openCapsule(capsule, { identities: [jury] });
```

## Run your own beacon network

With `chronos-beacon`, a group of organisations can run its own beacon network. The group key comes out of a
distributed ceremony, so no member, including whoever organises it, ever holds the whole key.

```bash
alias chronos-beacon="node packages/beacon/dist/cli.js"

# 1. agree on members (their Chronos public keys and node URLs), threshold and clock
chronos-beacon ceremony new --name consortium -t 2 --period 3 \
  -m chronos1…@https://a.example -m chronos1…@https://b.example -m chronos1…@https://c.example

# 2. every member contributes, and publishes their deal to the others
chronos-beacon ceremony deal -c ceremony.json -i me.key

# 3. every member derives their key share; compare the group fingerprint it prints with everyone else
chronos-beacon ceremony finish -c ceremony.json -i me.key -d deal-1.json -d deal-2.json -d deal-3.json

# 4. run the node
chronos-beacon serve -n node-1.json -p 8080
```

Then lock to it, alone or together with the public network:

```bash
chronos seal plan.pdf --in 90d --lock quicknet --lock network.json --time-threshold 2
chronos --network network.json open plan.pdf.chronos
```

With `--time-threshold 2` of two networks, neither the public network nor your consortium can open the capsule
alone. With `1` of two, it survives either of them disappearing.

## Contracts, keeper and web

```bash
pnpm web                                              # web app at http://localhost:5174
pnpm --filter @guiamia/chronos-contracts test             # includes real BLS verification on-chain
pnpm --filter @guiamia/chronos-contracts exec hardhat ignition deploy ignition/modules/Chronos.ts --network sepolia
# permissionless keeper (anyone can run it)
RPC_URL=… PRIVATE_KEY=… REGISTRY=0x… ORACLE=0x… node packages/keeper/dist/cli.js
```

On chains without EIP-2537 (before Prague/Pectra), deploy `BeaconOracle` with `clockFallback=true`.

## Use cases

| Case | How |
|---|---|
| Sealed tenders and auctions | `ChronosSealedBidAuction` + `sealBid`: bids stay unreadable until the closing round, and a bid nobody reveals forfeits its deposit |
| Embargoed publication | `public` capsule registered in `ChronosRegistry`: the keeper reveals it for everyone at once, and the commitment proves authorship and date |
| Exams | `anyOf` capsule for the exam centres, opening at exam time |
| Games and events | `ChronosRegistry` with a `hook` that unlocks on-chain content; verifiable randomness from `BeaconOracle` |
| Predictions | register only the commitment now and reveal the content later; the registration block proves when it existed |
| Time capsules, letters to heirs | the committees must still exist when the date arrives, which is uncertain over many years. Lock to several networks and keep a conventional copy. `ChronosWill` handles funds with a dead man's switch |

## Security

Read the [threat model](docs/THREAT_MODEL.md). In short: capsules are irrevocable, metadata is public, trust
rests on the thresholds of the committees a capsule is locked to, long horizons are a bet on those committees
surviving, the time lock and author signatures are not post-quantum (recipient slots are), and nothing here is
audited. To report a vulnerability see [SECURITY.md](SECURITY.md).

## License

MIT.
