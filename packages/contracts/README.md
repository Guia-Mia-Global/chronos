# @guiamia/chronos-contracts

Solidity contracts of GMG Chronos, with their ABIs and bytecode for viem or ethers.

| Contract | Role |
|---|---|
| `BeaconOracle` | on-chain clock and randomness for one beacon network; verifies BLS signatures with the EIP-2537 precompiles |
| `ChronosRegistry` | records capsule commitments (proof of existence) and lets anyone reveal them after the round, calling an optional hook |
| `ChronosSealedBidAuction` | first-price auction with bids time-locked to the closing round |
| `ChronosWill` | dead man's switch for ETH, linked to a capsule in the registry |

> **Experimental, not audited.** Do not move real funds with these contracts. On chains without EIP-2537
> (before Prague/Pectra), deploy `BeaconOracle` with `clockFallback = true`.

```bash
npm install @guiamia/chronos-contracts
```

```ts
import { chronosRegistryAbi, beaconOracleAbi, beaconOracleBytecode } from "@guiamia/chronos-contracts/abis";
```

The Solidity sources are included under `contracts/`. The constructor arguments of `BeaconOracle` for a beacon
network come from `oracleArgs(network)` in `@guiamia/chronos-core`.

Before bidding in a `ChronosSealedBidAuction`, check the parameters the seller chose: the oracle, the forfeit
recipient, the reveal window and the close margin.

Source code, [protocol specification](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/PROTOCOL.md) and [threat model](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/THREAT_MODEL.md): [github.com/Guia-Mia-Global/chronos](https://github.com/Guia-Mia-Global/chronos).

## License

MIT
