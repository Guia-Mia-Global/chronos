# @guiamia/chronos-beacon

Reference beacon node for GMG Chronos. A group of organisations can run its own threshold-BLS beacon network
and use it as a time authority, alone or together with the public network. The group key comes out of a
distributed ceremony, so no member ever holds the whole key.

> **Experimental, not audited.** The ceremony aborts on any fault instead of excluding the faulty member, and
> membership cannot change without creating a new network.

```bash
npm install -g @guiamia/chronos-beacon

# 1. agree on members (their Chronos short keys and node URLs), threshold and clock
chronos-beacon ceremony new --name consortium -t 2 --period 3 \
  -m chronos1…@https://a.example -m chronos1…@https://b.example -m chronos1…@https://c.example

# 2. every member contributes, and sends their deal file to the others
chronos-beacon ceremony deal -c ceremony.json -i me.key

# 3. every member derives their key share; compare the printed group fingerprint with everyone else
chronos-beacon ceremony finish -c ceremony.json -i me.key -d deal-1.json -d deal-2.json -d deal-3.json

# 4. run the node
chronos-beacon serve -n node-1.json -p 8080
```

The ceremony writes `network.json`, which anyone can pass to `chronos seal --lock network.json`. Identity
passphrases come from `CHRONOS_PASSPHRASE`; the node share is encrypted with `CHRONOS_NODE_PASSPHRASE` when it
is set.

The package also exports the ceremony, threshold-signing and node functions for embedding in other servers.

Source code, [protocol specification](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/PROTOCOL.md) and [threat model](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/THREAT_MODEL.md): [github.com/Guia-Mia-Global/chronos](https://github.com/Guia-Mia-Global/chronos).

## License

MIT
