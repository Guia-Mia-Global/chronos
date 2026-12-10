# @guiamia/chronos-cli

The `chronos` command: seal files that nobody, you included, can decrypt before a chosen date, and open them
afterwards.

> **Experimental, not audited.** The time lock is not post-quantum; the recipient key slots are.

```bash
npm install -g @guiamia/chronos-cli

chronos keygen -o ana.key -l Ana          # asks for a passphrase; prints Ana's recipient key (chronospq1…)
chronos seal letter.pdf --in 30d -t ana.key --title "In a month"
chronos inspect letter.pdf.chronos
chronos open letter.pdf.chronos -k ana.key   # before the date: [LOCKED], exit code 3
```

| Command | What it does |
|---|---|
| `keygen`, `passwd`, `pubkey` | create an identity, change its passphrase, print its recipient key |
| `seal` | encrypt a file to a date (`--at`, `--in`, `--round`), for recipients (`-t`, `-m`) or for everyone |
| `inspect` | show the public header, unlock status and integrity of a capsule |
| `open`, `share` | decrypt a capsule; export your share of an m-of-n capsule |
| `networks`, `round`, `beacon` | list beacon networks, convert between time and rounds, fetch a verified beacon |
| `bid` | seal and open bids for `ChronosSealedBidAuction` |

`--detached` streams files of any size. Scripts can pass the passphrase with `CHRONOS_PASSPHRASE` or
`--passphrase-file`. `--lock <network.json>` locks to your own beacon network (see `@guiamia/chronos-beacon`).

Requires Node 22 or later.

Source code, [protocol specification](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/PROTOCOL.md) and [threat model](https://github.com/Guia-Mia-Global/chronos/blob/HEAD/docs/THREAT_MODEL.md): [github.com/Guia-Mia-Global/chronos](https://github.com/Guia-Mia-Global/chronos).

## License

MIT
