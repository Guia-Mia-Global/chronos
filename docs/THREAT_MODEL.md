# Threat model

Nothing here has been audited by a third party. Do not move real money with the contracts, or seal anything
whose early disclosure would be serious, until that has happened.

## What Chronos guarantees

| Property | Mechanism |
|---|---|
| Nobody, not even the author, opens before the unlock time | `kTime` is only recoverable with the signatures of the unlock rounds, which do not exist before the committees produce them |
| Only recipients open after the unlock time | `kId` is sealed to each recipient with X-Wing (X25519 + ML-KEM-768), or split with Shamir and each share sealed the same way |
| Non-recipients cannot open, even later with a quantum computer | breaking a slot needs breaking ML-KEM-768 as well as X25519 |
| Header integrity (date, networks, policy, metadata) | the header is the AAD of the payload encryption, and the capsule `id` is checked |
| Authorship | optional Ed25519 signature over the `id` |
| Proof that the information existed at time T | commitment `keccak256(salt‖revealData)` recorded on-chain |
| Opening without a server | network keys are inside the capsule, beacons are verified with BLS, any relay or file can supply them |
| Execution without a server | anyone can call `submitBeacon`, `reveal`, `revealBid`, `finalize`, `settle` |
| Secret keys at rest | identity files and the web vault are encrypted with a passphrase (scrypt + AES-256-GCM) |

## Trust assumptions

1. **Committee thresholds.** A beacon network can sign future rounds if `t` of its members collude, and so open
   early everything locked to it. This is the central assumption of any committee-based time lock.
   Mitigation in Chronos: lock to several independent networks (`t`-of-`n`). Opening early then needs a colluding
   threshold inside each of `t` different networks.
2. **Committee availability.** If a network stops signing for good, capsules that need it cannot be opened.
   There is precedent: a public network ("fastnet") was retired in 2023 and ciphertexts for its later rounds
   became undecryptable. Mitigation: `t`-of-`n` with `t < n` survives `n − t` networks disappearing. For anything
   critical, also keep a copy in conventional custody.
3. **Horizon.** Both points get worse with time. A lock of days or months on a live network is a very different
   bet from a lock of ten years. Chronos does not stop you from sealing to 2040; this document asks you not to
   rely on it alone.
4. **Cryptography.** BLS12-381 pairings, ML-KEM-768, AES-256-GCM, X25519, Ed25519, SHA-256, Keccak-256, scrypt.
   **The time lock is not post-quantum:** an attacker with a large quantum computer could compute the round
   signatures of any network and lift the time condition of every capsule, including ones stored today
   ("harvest now, decrypt later"). Public capsules then open for that attacker, and capsules with recipients
   open early for their recipients. The recipient key slots keep everyone else out; author signatures (Ed25519)
   can be forged. The full table is in section 8 of [PROTOCOL.md](PROTOCOL.md). The slots use
   `@noble/post-quantum`, which has not been audited.
5. **Clocks.** A committee member signs a round when its own clock says the time has come. Opening early by
   clock error takes `t` members with wrong clocks.
6. **Unknown networks.** A capsule may be locked to a network this software does not know. Its parameters are
   read from the capsule and are internally consistent, but nothing says who runs it. Whoever does can open the
   capsule early. The CLI and the web app warn about it. An unknown network cannot use the name of a known one.
7. **One key, one clock.** A round signature is bound to the round number and the group key, not to the network
   id. A committee must never reuse its key for a second network with a faster clock: its signatures would open
   locks of the first network early. Chronos refuses to lock one capsule to two networks with the same key, but
   cannot stop a committee from doing this to itself.
8. **Auction parameters are the seller's.** The oracle, the forfeit recipient and the windows of a sealed-bid
   auction are chosen by whoever deploys it. A bidder who does not check them is trusting the seller.

## Limits by design

* **Irrevocable.** Once sealed, a capsule opens at its time even if the author changes their mind. "Cancelling"
  means destroying **every** copy, which cannot be verified. Do not seal what you may need to retract.
* **Metadata is public:** title, description, unlock time, size, networks and recipient keys.
* **Content revealed on-chain is public forever.** `full` mode publishes the content; `digest` (default)
  publishes only its hash.
* **Shamir shares are sensitive:** whoever gathers `m` shares (and the beacons) opens the capsule.
* **Round time** is `genesis + (r−1)·period`. A network can be late; it should never be early.
* **Oracle clock mode:** `clockFallback` accepts `block.timestamp`, which block producers can shift by a few
  seconds. On chains with EIP-2537, prefer strict mode (verified beacons only).
* **Reference beacon node:** the ceremony aborts on any fault instead of excluding the faulty member, there is
  no key resharing yet (membership cannot change without creating a new network), and members authenticate
  each other only through the signed ceremony files. Deal files carry every share encrypted to the members'
  long-term identity keys: exchange them among members rather than publishing them, because whoever later
  steals `t` identity keys and has the deal files can rebuild the group key. The node has no rate limiting
  beyond a cap on concurrent work; put it behind a reverse proxy. See [VISION.md](VISION.md) for the planned work.
* **Reviewed, not audited.** One independent review pass found a key-ceremony attack and several validation
  bugs, which are fixed. A single review pass does not establish that the code is correct.

## Attacks considered

| Attack | Result |
|---|---|
| Changing the date, networks or policy in the header | the AEAD fails → `TAMPERED` |
| Pointing a lock at an earlier round whose beacon is known | the lock was built for the original round; the IBE check fails → `TAMPERED` |
| Claiming a well-known network with a different key | parameters do not match the known network → `TAMPERED` |
| Malicious relay sending a false beacon | local BLS verification rejects it; the next relay is tried |
| Truncating, reordering or extending a streamed payload | chunk authentication with the final-chunk flag fails → `TAMPERED` |
| A single network (or its whole committee) opening a multi-network capsule | it holds one Shamir share of `kTime`; `t` networks are needed |
| Front-running a registration | the key depends on `msg.sender` |
| Bidder who posts an undecryptable ciphertext to decide later | not revealing forfeits the whole deposit, which is at least the bid |
| Seller suppressing reveals to pocket forfeits | forfeits never go to the seller |
| Bid placed after the beacon is already public | bidding closes a margin before the round |
| Thousands of dust bids to make the auction unfinishable | no loop over bidders; a deposit must at least meet the reserve |
| Auctioneer peeking at bids | impossible before the closing round; only the deposit (an upper bound) is visible |
| Committee member sending wrong partial signatures | each partial is verified against the member public share and ignored if wrong |
| Dealer sending inconsistent shares in the key ceremony | shares are checked against signed public commitments; the ceremony stops and names the dealer |
| Dealer choosing its commitment from the others' to learn the group secret (rogue key) | every deal needs a proof of possession of its own secret, bound to the ceremony and the dealer |
| Dealer showing different deals to different members | the group key would match but the shares would not fit. Members compare the group fingerprint, which covers every public share, before use; nodes refuse to start on a mismatch. **This relies on members actually comparing it** |
| Claiming someone else's capsule by signing its id | the author key is part of the authenticated header; a signature by any other key is rejected |
| Capsule naming a file outside the working directory | the CLI reduces the stored name to a plain file name |
| Relay that stalls or answers in an odd format | the timeout covers the whole answer, signatures are normalised, and the next relay is tried |
| Auction whose oracle never learns the round | after 14 days anyone can abort it and every deposit is refunded |
| Recipient key with someone else's name and fingerprint but the attacker's ML-KEM key | the X-Wing key must carry an Ed25519 signature by the identity it claims; decoding refuses it otherwise |
| Recording capsules now to break X25519 with a quantum computer later | the key slots also need ML-KEM-768 broken; the time lock does not resist (see assumption 4) |
| Stolen identity file or browser profile | the secret key is encrypted with the passphrase; scrypt makes guessing expensive |
