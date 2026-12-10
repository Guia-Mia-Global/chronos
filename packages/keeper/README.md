# @guiamia/chronos-keeper

Permissionless relayer for GMG Chronos. When a round arrives it submits the beacon to `BeaconOracle`, opens the
public capsules registered in `ChronosRegistry` and reveals them, and reveals and settles sealed-bid auctions.
Anyone can run one; if a keeper stops or censors, another one does the same job.

> **Experimental, not audited.** A public keeper cannot reveal capsules with recipients unless it is given one of
> their identities.

```bash
npm install -g @guiamia/chronos-keeper

RPC_URL=https://… PRIVATE_KEY=0x… REGISTRY=0x… ORACLE=0x… chronos-keeper
```

| Variable | Meaning |
|---|---|
| `RPC_URL`, `PRIVATE_KEY` | JSON-RPC endpoint and the key that pays gas (required) |
| `REGISTRY`, `ORACLE`, `AUCTION` | contracts to serve; `AUCTION` takes a comma-separated list |
| `NETWORK_FILE`, `BEACON_RELAYS` | the beacon network the oracle follows (default quicknet) and relays to use |
| `IDENTITY_FILES`, `IDENTITY_PASSPHRASE` | identities the keeper may use to open recipient capsules |
| `FROM_BLOCK`, `INTERVAL_MS`, `STATE_FILE`, `IPFS_GATEWAY` | indexing start, polling interval, state file, IPFS gateway |

The keeper stores its index in the state file, so a restart resumes where it stopped. `ChronosKeeper` is also
exported for use as a library.

Source code, [protocol specification](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/PROTOCOL.md) and [threat model](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/THREAT_MODEL.md): [github.com/Guia-Mia-Global/chronos](https://github.com/Guia-Mia-Global/chronos).

## License

MIT
