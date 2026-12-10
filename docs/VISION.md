# Design of the next version

Proposals for after version 1 of the protocol. Nothing described in sections 3 to 5 is implemented; section 2
summarises what is.

## 1. What can and cannot be achieved

Only two ways of encrypting "to the future" are known:

| Family | Idea | Advantage | Limit |
|---|---|---|---|
| Sequential computation (Rivest-Shamir-Wagner puzzles, VDFs) | opening takes N operations that cannot be parallelised | no one has to be trusted | the opening time depends on the attacker's hardware, opening costs energy and is imprecise; the RSW puzzle falls to a quantum computer |
| Threshold committee | a group publishes the key when the time comes | exact time, opening is free | fewer than `t` members must collude, and the committee must stay alive |

A third, witness encryption over a blockchain ("opens once block N exists"), is not practical with current
cryptography.

No known design removes both the trust and the imprecision. The proposals in section 3 combine the two
families, spread trust across several committees, make collusion costly and provable, and keep a capsule from
being lost when one party disappears.

## 2. What version 1 does

* Its own time lock (Boneh-Franklin FullIdent on BLS12-381), with no third-party code apart from the curve, hash
  and AES primitives.
* Network-agnostic protocol: any BLS committee can be a time authority. Reference node and a key ceremony with
  no trusted dealer.
* Capsules locked to `t` of `n` independent networks, carrying the parameters of their networks.
* Hybrid X25519 + ML-KEM-768 (X-Wing) recipient key slots: a non-recipient cannot read a capsule, even with a
  future quantum computer.

Still unsolved:

1. A committee that colludes once opens **everything** in its network's future, without leaving a trace.
2. A committee that disappears leaves capsules that can never be opened (unless `t < n` was used).
3. A committee's membership cannot change without creating a new network.
4. A quantum computer breaks the time condition, including for capsules already stored: public capsules would
   open early, and capsules with recipients would open early for those recipients only.
5. The only condition is "the date has arrived". A will should open on death or inactivity, not on a fixed date,
   and should be revocable.
6. A contract cannot check that a ciphertext contains what was committed (hence the forfeit in the auction).

## 3. Proposals, by value

### 3.1 Committees that change members without changing key (priority 1)

Committee members change over the years, and today that forces a new network and orphans the capsules of the
old one. This is what happened with fastnet, the public network retired in 2023.

The known solution is proactive resharing. Each old member `j` deals its share `x_j` to the new committee with a
polynomial of degree `t'−1`, and each new member `k` combines what it receives with Lagrange coefficients:
`x'_k = Σ λ_j · s_{j→k}`. The group secret does not change, so the public key stays the same and every existing
capsule remains valid. Old shares cannot be combined with new ones: an attacker would have to compromise `t`
members within the same epoch. It builds on the current ceremony (same Feldman commitments, same signed files)
with one added check: that the constant term of `j`'s deal matches its public share.

It comes first because, without member rotation, a long horizon depends on the original committee staying
complete.

### 3.2 Programmable conditions and revocation (priority 2)

In identity-based encryption the "identity" can be any string. Today it is the round number; it can also be the
hash of a condition:

```
identity = H( "chronos/cond/v1" ‖ chain ‖ contract ‖ predicate ‖ parameters )
```

Committee members sign that identity only once each of them has checked, on its own node of the chain, that the
predicate holds. Encryption and decryption do not change. With this:

* a capsule opens "after round R and if the registry does not mark it as revoked": the author revokes with a
  transaction and the committee never signs;
* a will opens "if `ChronosWill` has had no heartbeat for 90 days", and does not open while the owner is alive;
* a capsule can wait for an on-chain event: an auction settling, an oracle publishing a result, m of n signers
  approving.

The cost is that members need to read a chain, and the predicate has to be defined precisely (block finality,
reorganisations). Trust stays the same: `t` members.

### 3.3 Provable, costly betrayal (priority 3)

Today collusion costs nothing and leaves no evidence. Yet a partial signature for a future round can be checked
by anyone against the member's public share, which is already published, so a partial leaked early is
cryptographic proof of fraud by that member.

Each member would post a bond in a contract that accepts `(member, round, partial)` and, if the round is in the
future according to the chain and the partial verifies (the same pairing check `BeaconOracle` already does),
pays the bond to whoever submits the proof. Whoever receives an illicit partial gains more by reporting it than
by cooperating, so no conspirator can trust the others. It does not detect collusion that never leaks anything,
but it makes collusion unstable and puts a minimum price on buying a member.

### 3.4 Second, post-quantum lock (priority 4)

No threshold identity-based encryption that is post-quantum and practical exists (section 3.8). Meanwhile, the
time condition of everything sealed today is exposed to "harvest now, decrypt later". The proposal is a second
lock that uses only symmetric cryptography and ML-KEM, at the cost of sealing requiring a connection:

1. Each member `i` holds a master secret `m_i`. The round key is `k_{i,r} = PRF(m_i, r)`.
2. When sealing, the author splits `kPQ` with Shamir and sends share `i` to member `i` over an ML-KEM channel.
   The member returns `AEAD(k_{i,r}, share_i)` and stores nothing.
3. The answers travel inside the capsule. When the round arrives, each member publishes `k_{i,r}` and anyone can
   decrypt the shares.

The data key is then derived from `kIBE ‖ kPQ ‖ kId`. Opening early requires breaking both locks: BLS, which
falls to a quantum computer, and the symmetric one, which does not. The trust model is unchanged (`t` colluding
members), but offline sealing is lost, and each member sees a share, encrypted to it, at sealing time.

### 3.5 Slow gate: nothing lost for good (priority 5)

If every committee of a capsule disappears, the capsule is lost. One way out is to add a sequential-computation
puzzle as one more "network" in the split of `kTime`: the author generates an RSA modulus `N = p·q`, computes
`b = a^(2^T) mod N` with the `φ(N)` shortcut, forgets `p` and `q`, and encrypts a share under `b`. Without the
factorisation, opening takes `T` sequential squarings. The author generating the modulus is not a problem, since
the author already knows the content.

`T` would be calibrated with a wide margin (for example, three times the horizon on the best known hardware) so
the slow gate is never faster than the date. Even so, calibration is an estimate and hardware improves, so the
gate guarantees "will open some day", not "not before". A quantum computer also factors `N` and opens it at
once. It can therefore only be one more part of the threshold, as a fallback, never the only one.

### 3.6 Metadata privacy (priority 6)

Today recipient keys are public in the header. Proposal: fixed-size slots without a `to` field, which each
recipient tries to decrypt; threshold and number of recipients padded to a standard size; title and description
encrypted under a key that depends only on `kId`, so recipients can read them before the date and others never.

### 3.7 Ciphertexts verifiable on-chain (open)

The auction forfeits deposits because the contract cannot check that a ciphertext matches its commitment. A
proper fix needs a zero-knowledge proof of correct encryption, or a scheme whose decryption can be verified with
the available precompiles (the pairing precompile returns a boolean, not the group element that would be
needed). It is a research problem; the forfeit is the practical answer until then.

### 3.8 Non-interactive post-quantum time lock (research)

The ideal would be a drop-in replacement for BLS: a threshold committee whose "signature" of the round serves as
the private key of an identity-based encryption scheme that resists quantum computers, with no need for the
author to contact anyone when sealing. The known directions and where they stand:

* **Lattice-based IBE** (the Gentry-Peikert-Vaikuntanathan family, 2008). The encryption exists; what is missing
  is a mature way for a committee to generate and use the master trapdoor shared under a threshold, with a
  dealer-free ceremony. Keys and ciphertexts are much larger than with BLS, and there is no audited
  implementation.
* **Post-quantum sequential-computation puzzles.** Puzzles based on RSA or class groups fall to a quantum
  computer. Alternatives built only on hash functions do not give a puzzle the author can create much faster
  than it takes to solve, which is exactly what is needed here.
* **Witness encryption** would solve the problem at the root, but there are no practical constructions.

Until one of these has years of public cryptanalysis and a reviewed implementation, proposal 3.4 is the
practical answer. The project does not design its own primitives: a new scheme without that scrutiny would be
weaker, not stronger, than the standards it combines.

## 4. The combined design

```
kTime = Shamir t-of-n across:
          ├─ public network A         (bonded committee, 3.3; resharing, 3.1)
          ├─ own network B            (consortium of the organisation and partners)
          ├─ network C with PQ lock   (3.4)
          └─ slow gate                (3.5, fallback, not post-quantum)
identity of each lock = H(condition)   (3.2: date, not revoked, inactivity…)
DEK = HKDF(kTime ‖ kPQ ‖ kId),  kId in X-Wing slots (already in version 1)
```

With all of it in place:

* no organisation, ourselves included, could open early or prevent the opening;
* a capsule could be revoked or depend on an event, not only on a date;
* betrayal would leave evidence and cost money;
* confidentiality against non-recipients already resists a quantum adversary, and with the PQ lock so would the
  time condition;
* no capsule would be lost for good because its committees disappeared.

## 5. Suggested order of work

| Step | What | Difficulty | Why in this order |
|---|---|---|---|
| 1 | Resharing (3.1) | medium, reuses the ceremony | without it there is no long-lived own network |
| 2 | Conditions and revocation (3.2) | medium-high | allows revocation and opening on inactivity, which cases involving funds need |
| 3 | Bonds and fraud proofs (3.3) | medium, reuses the oracle | gives an economic reason to trust a network |
| 4 | PQ lock (3.4) | medium | protects the time condition of whatever is sealed from then on |
| 5 | Slow gate (3.5) | low | fallback; the difficulty is calibration, not code |
| 6 | Metadata privacy (3.6) | low | product improvement |

Before any of them: an **external audit** of the cryptographic core and the contracts of version 1. A homegrown
implementation of identity-based encryption is exactly the kind of code that should not reach production
reviewed only by its author.
