# Security policy

GMG Chronos is experimental cryptographic software and has **not been audited**.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through the repository
private vulnerability reporting ("Security" tab, "Report a vulnerability"), with:

* what is affected (package, contract, file),
* how to reproduce it, ideally as a failing test,
* what an attacker gains.

You will get an acknowledgement, and credit in the fix unless you prefer otherwise.

## Scope

Everything in this repository. The parts where a mistake matters most:

* `packages/core/src/crypto/ibe.ts`: the time-lock primitive.
* `packages/core/src/capsule.ts`: key schedule and capsule validation.
* `packages/core/src/crypto/identity.ts`: identities, recipient keys and key slots (X25519, X-Wing).
* `packages/beacon/src/dkg.ts` and `threshold.ts`: key ceremony and threshold signing.
* `packages/contracts/contracts/*.sol`: contracts that hold funds.

## Known limits

They are listed in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and are not vulnerabilities: committee
collusion and availability, a time lock and author signatures that are not post-quantum, public metadata,
irrevocable capsules.
