# GMG Chronos protocol specification

Version 1, draft. Reference implementation: `packages/core` (TypeScript).

GMG Chronos specifies how to encrypt data so that nobody, its author included, can decrypt it before a given
moment. Decryption can also require recipient keys (any of N, or m-of-n), and a reveal can trigger smart
contract calls. No central server takes part in unlocking.

The time lock is identity-based encryption to a round of a threshold-BLS beacon network, implemented for this
protocol (section 2). A capsule can be locked to several independent networks (section 3), recipient keys are
sealed with a hybrid post-quantum KEM (section 4), and payloads are encrypted in chunks so they can be streamed.
Section 8 lists which parts resist a quantum computer and which do not.

## 1. Beacon networks

A beacon network is a committee that holds a BLS key in shares: no member knows the group secret key `sk`, and
`t` of the `n` members are needed to sign. Every `period` seconds the committee publishes the group signature of
the round number. The signature of a future round does not exist until the committee produces it.

Scheme `bls12381-g1sig-rfc9380`:

```
message(r)   = sha256(u64be(r))
Qid(r)       = hash_to_curve_G1(message(r))      RFC 9380, DST "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
signature(r) = sk · Qid(r)                        48 bytes, compressed G1
publicKey    = sk · G2                            96 bytes, compressed G2
time(r)      = genesisTime + (r - 1) · period
```

A network is fully described by `{ name, chainHash, publicKey, period, genesisTime, scheme }`. For networks
defined with Chronos, `chainHash = sha256(canonicalJson({genesisTime, period, publicKey, scheme}))`, so the
identifier certifies the parameters. One network is built in: **quicknet**, the public network run by the League
of Entropy, which uses this scheme (only its public parameters are used; its identifier is the one it publishes).

Anyone can run a network: `packages/beacon` is a reference node (section 6).

## 2. Time lock (identity-based encryption to a round)

Chronos encrypts a 32-byte key to a round with Boneh-Franklin FullIdent (IBE with the Fujisaki-Okamoto
transform), where the identity is the round and the identity private key is the round signature:

```
encrypt(P, r, M):                        decrypt(S = signature(r), (U, V, W)):
  sigma = random(32)                       sigma = V xor H2( e(S, U) )
  k     = H3(sigma ‖ M)   (scalar)         M     = W xor H4(sigma)
  U     = k · G2                           accept only if  H3(sigma ‖ M) · G2 == U
  V     = sigma xor H2( e(k·Qid(r), P) )
  W     = M     xor H4(sigma)
```

`e(S, U) = e(sk·Qid, k·G2) = e(k·Qid, sk·G2) = e(k·Qid, P)`, so both sides derive the same mask.

* `H2(x) = sha256("chronos/ibe/v1/h2" ‖ Fp12_bytes(x))`
* `H3` = RFC 9380 `hash_to_field` to the scalar field, DST `chronos/ibe/v1/h3`
* `H4(x) = sha256("chronos/ibe/v1/h4" ‖ x)`

Sealing needs only the network public key: it is offline. Opening needs the round signature, which can come
from any HTTP relay, a blockchain or a file: it is verified with BLS against the network public key before use.
The final check makes any modified ciphertext, or a signature of another round or network, fail.

For small self-contained blobs (sealed bids) there is a binary form:
`"CTL1" ‖ chainHash(32) ‖ round(u64) ‖ U(96) ‖ V(32) ‖ W(32) ‖ iv(12) ‖ AES-256-GCM(data)`, where the IBE
message is a fresh key and the data key is `HKDF(key, salt = first 44 bytes, info = "chronos/v1/timelock")`.

## 3. Key schedule of a capsule

```
kTime   = random(32)                 time condition
            one network    → IBE(kTime, round R)
            n networks     → Shamir(kTime, n, t) over GF(2^8); share i → IBE(network i, round R_i)
kId     = random(32) | ∅             permission condition
            public     → ∅
            anyOf      → kId sealed to each recipient (X-Wing + HKDF + AES-256-GCM)
            threshold  → Shamir(kId, n, m); share i sealed to recipient i
aad     = sha256(canonicalJson(header))
DEK     = HKDF-SHA256(ikm = kTime ‖ kId, salt = aad, info = "chronos/v1/dek")
payload = STREAM(AES-256-GCM, DEK, 64 KiB chunks, aad) over frame
frame   = "GMC1" ‖ salt(32) ‖ u32be(len) ‖ innerJson{filename, mime} ‖ content
```

Opening needs both halves: `kTime` (exists only after the rounds are emitted) and `kId` (only recipients
have it). Before the unlock time, not even all recipients together, nor the author, can open the capsule; after
it, non-recipients still cannot.

### Several networks (t-of-n)

With `n` networks and time threshold `t`, the capsule opens once `t` of them have emitted their round. Opening
early takes a colluding threshold in `t` independent networks; the capsule survives `n − t` networks going away.
`R_i` is the first round of network `i` at or after the requested time. The default threshold is a majority.

### Chunked payload

The plaintext frame is cut into 64 KiB chunks. Chunk `i` is encrypted with AES-256-GCM, nonce
`prefix(7 random bytes) ‖ u32be(i) ‖ last(1)` and the header AAD. All chunks but the last are exactly 64 KiB.
The `last` flag makes truncation, reordering and extension fail. Payloads can be sealed and opened as streams.

## 4. Capsule format (`.chronos`, JSON)

| Field | Authenticated | Description |
|---|---|---|
| `header.protocol`, `version` | yes (AAD) | `"chronos"`, `1` |
| `header.unlock` | yes | `time` (informative), `threshold`, `locks[]` = `{ network{…full parameters…}, round }` |
| `header.policy` | yes | `public` · `anyOf{recipients}` · `threshold{threshold, recipients}`; recipients are short keys |
| `header.commitment` | yes | `keccak256(salt ‖ revealData)`, mode `digest` (revealData = sha256(content)) or `full` |
| `header.meta` | yes | title, description, tags, `createdAt` (all **public**) |
| `header.author` | yes | public key of the author, present when the capsule is signed |
| `timeLocks[]` | via DEK | one `{u, v, w}` per lock, same order |
| `slots[]` | via AAD | one `{to, kem: "X-Wing", enc, iv, ct}` per recipient, same order |
| `payload` | yes | `alg`, `nonce`, `size`, `sha256`, and `data` (inline, base64) or `uri` (detached) |
| `id` | n/a | `sha256(canonicalJson({header, timeLocks, slots, payload without data/uri}))` |
| `author` | n/a | `{publicKey, signature}`: Ed25519 signature over `"chronos/v1/author" ‖ id`. Must match `header.author`: since the header is authenticated, nobody else can sign the same capsule and claim it |
| `anchors[]` | **no** | pointers to on-chain registrations (hints, not trust) |

A capsule carries the full parameters of its networks, so it can be opened by software that has never heard of
them. A capsule cannot lie about a known network (its parameters must match), and an unknown network must be
self-certifying. Unknown networks are reported to the user: whoever runs one can open the capsule early.

Checks when opening: recomputed `id`, payload digest, author signature, the IBE check of each lock, the AEAD
(any change to the header breaks decryption) and finally the commitment.

### Identities and key slots

A 32-byte seed yields three keys: Ed25519 (signing), its X25519 equivalent (used only by the beacon ceremony,
section 6), and an X-Wing key (capsule key slots) generated from `xwingSeed = HKDF-SHA256(seed, info = "chronos/v1/xwing-seed")`. X-Wing
(draft-connolly-cfrg-xwing-kem) combines X25519 and ML-KEM-768 (FIPS 203): its shared secret stays secret as
long as either component is unbroken. An identity has two public forms:

```
short key      "chronos1"   + base64url(ed25519Pub(32) ‖ sha256(ed25519Pub)[0..4])
recipient key  "chronospq1" + base64url(ed25519Pub(32) ‖ xwingPub(1216) ‖ binding(64) ‖ checksum(4))
binding  = Ed25519 signature over "chronos/v1/pq-key" ‖ xwingPub
checksum = sha256(ed25519Pub ‖ xwingPub ‖ binding)[0..4]
```

The short key names the identity in capsules (`policy.recipients`, slot `to`, `author`) and is what
fingerprints are computed from. The recipient key is what others need to seal a capsule to the identity. The binding signature is checked on decoding, so nobody can pair someone else's short key and
fingerprint with an X-Wing key of their own.

```
(enc, ss) = X-Wing.Encaps(xwingPub)
key       = HKDF-SHA256(ss, salt = enc ‖ shortKey, info = "chronos/v1/slot-xwing")
ct        = AES-256-GCM(key, iv, kId or share, aad = header AAD)
```

A capsule can only be sealed to recipient keys; a short key is refused, so every slot is hybrid. Identity files
store the seed encrypted with a passphrase (scrypt N=2^17, r=8, p=1 + AES-256-GCM) and the recipient key in the
clear, so it can be shared without the passphrase.

### Recipient threshold (m-of-n)

Each recipient decrypts their share with `chronos share`. Shares are exchanged over a private channel and
combined by Lagrange interpolation. Exchanging shares before the date does **not** bring the opening forward,
because `kTime` is still missing.

## 5. On-chain layer (EVM)

Encryption cannot be revoked or made conditional on a contract, and a contract cannot keep secrets. The on-chain
layer therefore leaves decryption off-chain and handles what happens when the information is revealed.

| Contract | Role |
|---|---|
| `BeaconOracle` | Trustless clock and randomness for one network. `submitBeacon(round, sig, sigPoint)` verifies the BLS signature on-chain (EIP-2537 precompiles: RFC 9380 hash-to-curve + pairing, about 220k gas). `isRoundReached(r)` is true once a round ≥ r has been verified (or, if configured, by `block.timestamp`) |
| `ChronosRegistry` | `seal(clientId, round, commitment, uri, hook, hookData)` records the commitment, which proves the content existed at that block time. `reveal(key, salt, revealData)` can be called by anyone after the round; it checks the commitment and runs `hook.onReveal` |
| `ChronosSealedBidAuction` | sealed-bid auction (below) |
| `ChronosWill` | dead man's switch for funds: pays the heirs if the owner stops sending heartbeats; links the capsule with the letter |

`key = keccak256(abi.encode(msg.sender, clientId))` prevents front-running of a registration.

### Sealed-bid auction

Each bid is a commitment `keccak256(abi.encode(bidder, amount, salt))`, a time-lock ciphertext of the same
values, and a deposit ≥ the bid. Rules that make it sound:

* **Bidding closes `closeMargin` seconds before the round.** Otherwise a transaction could land in a block
  stamped before the round after the beacon is already public.
* **The reveal window starts when the round is first seen on-chain**, not at the scheduled time, so a late
  beacon never eats into it.
* **A bid nobody reveals inside the window forfeits its deposit.** The contract cannot verify that a ciphertext
  encrypts the committed bid, so a bidder could post garbage and decide later whether to reveal. Forfeiture makes
  that option worthless. The forfeit goes to `forfeitRecipient`, which cannot be the seller (the seller must not
  profit from bids staying hidden); `address(0)` burns it, and is the only setting a bidder does not have to take
  on trust, since the seller chooses the address. An honest bidder knows their own `(amount, salt)` and can
  always reveal themselves.
* **Settlement is per bidder** (`settle` / `withdraw`), in constant gas. There is no loop over bidders, so no
  number of bids can make the auction impossible to finish.
* **Abort.** If the oracle never reports the closing round (the beacon network died, or nobody relays), nothing
  can be revealed. Fourteen days after the scheduled round anyone can `abort()`: every deposit is refunded in
  full and nothing is forfeited.

What a bidder has to check before bidding, because the seller chooses them: the `oracle` (it must be a strict
`BeaconOracle` of the network the bids are locked to; a dishonest oracle could open the reveal window before
anyone can decrypt), the `forfeitRecipient`, and that the reveal window (at least one hour) and the close margin
(at least 30 seconds; use minutes on chains whose block timestamps can lag) suit the chain. With an oracle in
clock mode the window starts at the scheduled time whether or not the beacon exists yet, so prefer strict mode.

### Permissionless keeper

`@guiamia/chronos-keeper` is a relayer anyone can run. When a round arrives it submits the beacon to the oracle,
downloads public capsules (`data:`, https or ipfs), opens them and calls `reveal`; it also reveals auction bids
and finalizes auctions. It keeps its index in a state file, so a restart resumes where it stopped. If a keeper
goes down or censors, another one (or the interested party) does the same job.

> Capsules with recipients can only be revealed on-chain by their recipients: a public keeper has no `kId`.

## 6. Running your own network

`packages/beacon` contains everything a committee needs:

* **Ceremony** (`chronos-beacon ceremony new | deal | finish`): distributed key generation (joint-Feldman) run
  as an exchange of signed files. Each member contributes a secret polynomial; shares travel encrypted to each
  member's Chronos identity; everyone verifies their share against public commitments. Nobody, and no dealer,
  ever knows the group key. Two safeguards are part of the ceremony:
  * every deal carries a **proof of possession** (a Schnorr proof, bound to the ceremony and the dealer, that the
    dealer knows the secret behind its constant commitment). Without it a member dealing last could choose its
    commitment as a function of the others and end up knowing the group secret;
  * members compare a **group fingerprint** (a hash of the threshold and of every member public share) over a
    channel they trust before using the network. A dealer who showed different deals to different members
    produces the same network id but different fingerprints. Nodes also check each other's fingerprint at
    start-up and refuse to run on a mismatch.
* **Node** (`chronos-beacon serve`): stateless apart from the key share. The partial signature of a round is a
  deterministic function of the share and the round, so there is no chain to synchronise. A beacon is assembled
  on demand from `t` verified partials. The node never signs a round whose time has not come by its own clock.
* The node serves `GET /{chainHash}/public/{round}`, the path the Chronos client reads, so the members' URLs
  are the network's relays.

## 7. End-to-end flow

```
author ──seal (offline)──▶ capsule.chronos ──(IPFS / email / disk)──▶ recipients
   │                              │
   └─ ChronosRegistry.seal(commitment, round)  ← proof of existence at block time T
                                  ⋮
networks reach their rounds ──▶ beacons (public, verifiable)
   ├─ recipient: openCapsule(beacons, identity) ──▶ content
   └─ keeper/anyone: BeaconOracle.submitBeacon → Registry.reveal(salt, revealData) → hook.onReveal(...)
```

## 8. Post-quantum status

| Part | Primitive | Against a large quantum computer |
|---|---|---|
| Time lock | Boneh-Franklin IBE on BLS12-381 | **broken**: the group secret key can be computed from the network public key, which signs every future round |
| Recipient key slots | X-Wing (X25519 + ML-KEM-768) | holds while ML-KEM-768 holds |
| Share encryption in the beacon ceremony | X25519 | broken, but it protects shares of a BLS key that is broken anyway |
| Author signature | Ed25519 | broken: signatures can be forged |
| Beacon verification, on-chain oracle | BLS12-381 pairings | broken: beacons can be forged |
| Payload, key derivation, hashes, Shamir | AES-256-GCM, HKDF-SHA256, SHA-256, Keccak-256, GF(2^8) sharing | holds (Grover's search leaves about 128-bit security for 256-bit keys) |
| Identity files at rest | scrypt + AES-256-GCM | holds, with a strong passphrase |

What this means for a capsule recorded today and attacked later with a quantum computer ("harvest now, decrypt
later"): the time condition no longer holds, so a recipient could open it early and a public capsule opens
for anyone. A capsule with recipients still cannot be read by anyone else, because `kId` stays protected by
ML-KEM-768.

No practical post-quantum threshold IBE is known, which is why the time lock has no post-quantum replacement.
[VISION.md](VISION.md) describes a second, symmetric lock that would cover it at the cost of offline sealing.
