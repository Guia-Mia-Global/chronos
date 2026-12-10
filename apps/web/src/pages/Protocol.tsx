import type { ReactNode } from "react";

/* Keep in sync with packages/core and packages/contracts. */

const SECTIONS = [
  { id: "introduction", n: "1", t: "Introduction" },
  { id: "preliminaries", n: "2", t: "Preliminaries" },
  { id: "construction", n: "3", t: "Construction" },
  { id: "onchain", n: "4", t: "On-chain execution layer" },
  { id: "security", n: "5", t: "Security analysis" },
  { id: "applications", n: "6", t: "Applications" },
  { id: "limitations", n: "7", t: "Limitations" },
  { id: "conclusion", n: "8", t: "Conclusion" },
  { id: "references", n: "", t: "References" },
];

// The app routes with the URL hash, so in-page links scroll instead of changing the hash.
const go = (id: string) => (e: React.MouseEvent) => {
  e.preventDefault();
  document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
};

const Cite = ({ n }: { n: number }) => (
  <a href={`#ref-${n}`} onClick={go(`ref-${n}`)} className="cite">
    [{n}]
  </a>
);

const Sec = ({ id, children }: { id: string; children: ReactNode }) => {
  const s = SECTIONS.find((x) => x.id === id)!;
  return (
    <h2 id={id} className="scroll-mt-24">
      {s.n && <span className="secnum">{s.n}</span>}
      {children ?? s.t}
    </h2>
  );
};

const Eq = ({ n, children }: { n: number; children: ReactNode }) => (
  <div className="eq">
    <div className="justify-self-center text-center">{children}</div>
    <span className="eqnum">({n})</span>
  </div>
);

const V = ({ children }: { children: ReactNode }) => <i>{children}</i>;

/** A variable with a subscript, e.g. k_T or σ_r. */
const Vs = ({ v, s }: { v: string; s: ReactNode }) => (
  <>
    <V>{v}</V>
    <sub>{s}</sub>
  </>
);

export function ProtocolPage() {
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-10 lg:grid-cols-[13rem_minmax(0,1fr)]">
      <aside className="hidden lg:block">
        <nav className="sticky top-24" aria-label="Document contents">
          <div className="eyebrow mb-3">Contents</div>
          <ol className="space-y-1.5 text-sm">
            {SECTIONS.map((s) => (
              <li key={s.id}>
                <a href={`#${s.id}`} onClick={go(s.id)} className="text-fg-muted transition-colors hover:text-brand-strong">
                  {s.n && <span className="mr-2 text-brand">{s.n}</span>}
                  {s.t}
                </a>
              </li>
            ))}
          </ol>
        </nav>
      </aside>

      <article className="paper panel rise mx-auto w-full max-w-[48rem] px-6 py-10 md:px-14 md:py-14">
        <div className="eyebrow">Technical paper · protocol version 1 · December 2026</div>
        <h1 className="mt-4 font-display text-2xl leading-snug text-fg md:text-3xl">
          GMG Chronos: a programmable time-lock encryption protocol on beacon networks
        </h1>
        <p className="!mt-3 font-sans text-sm !text-left text-fg-muted">Engineering team · GuíaMía Global</p>

        <section className="mt-8 rounded-xl bg-surface-2 px-6 py-5">
          <div className="font-sans text-sm font-bold">Abstract</div>
          <p className="!my-2 !text-left text-[0.98rem]">
            We present GMG Chronos, a protocol for publishing information that nobody, its author included, can decrypt before a set moment.
            The time condition is Boneh-Franklin identity-based encryption <Cite n={3} /> on BLS12-381, implemented for this protocol, in which
            the identity is a future round of a beacon network: a committee that publishes threshold BLS signatures at fixed intervals. The
            protocol does not depend on any particular network, and a capsule can require the rounds of <V>t</V> of <V>n</V> independent
            networks. Chronos combines that condition with a permission condition (recipients, or an m-of-n threshold through Shamir secret
            sharing <Cite n={4} />), whose keys are delivered with the hybrid KEM X-Wing (X25519 and ML-KEM-768) <Cite n={12} /> <Cite n={13} />,
            and with an execution layer on EVM-compatible chains, where beacons are verified on-chain with the BLS12-381 precompiles of
            EIP-2537 <Cite n={8} />. Sealing works offline, opening does not depend on any particular server, and any participant can carry out
            the on-chain reveal. Against a quantum computer the permission condition holds and the time condition does not; section 5 sets out
            both.
          </p>
          <p className="!mb-0 font-sans text-sm !text-left">
            <b>Keywords:</b> time-lock encryption, threshold BLS signatures, BLS12-381, identity-based encryption, commitments, smart contracts,
            post-quantum KEM.
          </p>
        </section>

        <Sec id="introduction">Introduction</Sec>
        <p>
          Many processes need information to stay closed until a date and then open for everyone at once: a will, an exam, the bids of an
          auction or the results of a study. The usual answer is to entrust custody to a third party who promises not to open early. Time-lock
          puzzles <Cite n={5} /> remove the custodian, but they cost computation and their opening time is imprecise.
        </p>
        <p>
          Another approach, proposed in <Cite n={2} />, is to encrypt to a future round of a committee that signs under a threshold: the
          decryption key is the signature the committee will publish for that round, and until then it does not exist. Chronos starts from that
          idea with its own implementation of encryption to a round and extends it in two directions. The first is spreading trust: a capsule
          can require the rounds of several independent networks, and its content is only decrypted if a permission condition is also met,
          protected with post-quantum cryptography. The second is execution: beacons are verified inside a smart contract, a commitment registry
          proves that the content existed before it was revealed, and anyone can complete the reveal with a permissionless relayer.
        </p>

        <Sec id="preliminaries">Preliminaries</Sec>
        <h3>2.1 Beacon networks and threshold BLS signatures</h3>
        <p>
          A beacon network is a committee of operators sharing a secret key <V>s</V> under a threshold scheme. In each round <V>r</V> the
          committee publishes the group BLS signature of the round number, with the signature in G<sub>1</sub> (48 bytes) and the public key in
          G<sub>2</sub> (96 bytes):
        </p>
        <Eq n={1}>
          <Vs v="σ" s={<V>r</V>} /> = <V>s</V> · <V>H</V>(SHA-256(<V>r</V>)), &nbsp;&nbsp; <V>PK</V> = <V>s</V> · <V>g</V>
          <sub>2</sub>
        </Eq>
        <p>
          where <V>H</V> is the hash-to-curve function of RFC 9380 <Cite n={6} /> and <V>r</V> is encoded as a 64-bit big-endian integer. No
          operator knows <V>s</V>: producing <Vs v="σ" s={<V>r</V>} /> takes the cooperation of a threshold of them, so the signature of a
          future round does not exist yet. Rounds are emitted every <V>p</V> seconds from genesis <Vs v="t" s="0" />:
        </p>
        <Eq n={2}>
          <V>t</V>(<V>r</V>) = <Vs v="t" s="0" /> + (<V>r</V> − 1) · <V>p</V>
        </Eq>
        <p>
          A network is defined by four public parameters: the key <V>PK</V>, the period <V>p</V>, the genesis <Vs v="t" s="0" /> and the
          signature scheme (<code>bls12381-g1sig-rfc9380</code>). Chronos is tied to none of them: any committee signing with that scheme can
          act as a time authority, and publishes its description in a <code>network.json</code> file with those parameters, a name and the list
          of its relays. The identifier of a new network (<code>chainHash</code>) is the SHA-256 of its parameters, so a description cannot
          change the key without changing its identity. The default network is <code>quicknet</code>, the public network of the League of
          Entropy <Cite n={1} />, with <V>p</V> = 3 s. It is the only public network of this kind the implementation has pinned, and only its
          public parameters are used.
        </p>
        <p>
          Beacons are obtained from interchangeable HTTP relays, or through any other channel, and whoever delivers them is never trusted: each
          signature is verified locally against the pinned group key.
        </p>

        <h3>2.2 Identity-based encryption to a round</h3>
        <p>
          In Boneh-Franklin identity-based encryption <Cite n={3} />, any string can act as a public key. Here the identity is the round number{" "}
          <V>r</V>: its public point is <Vs v="Q" s={<V>r</V>} /> = <V>H</V>(SHA-256(<V>r</V>)) and its private key is exactly the signature{" "}
          <Vs v="σ" s={<V>r</V>} /> of (1). Chronos implements the FullIdent variant (with the Fujisaki-Okamoto transform) on BLS12-381, using
          the @noble/curves library <Cite n={11} /> for curve arithmetic and the pairing <V>e</V>. To encrypt a 32-byte key <V>k</V>, a random{" "}
          <V>z</V> (32 bytes) is chosen and
        </p>
        <Eq n={3}>
          <V>x</V> = <Vs v="H" s="3" />(<V>z</V> ‖ <V>k</V>), &nbsp; <V>U</V> = <V>x</V> · <V>g</V>
          <sub>2</sub>, &nbsp; <V>V</V> = <V>z</V> ⊕ <Vs v="H" s="2" />(<V>e</V>(<V>x</V> · <Vs v="Q" s={<V>r</V>} />, <V>PK</V>)), &nbsp; <V>W</V> ={" "}
          <V>k</V> ⊕ <Vs v="H" s="4" />(<V>z</V>)
        </Eq>
        <p>
          The ciphertext is (<V>U</V>, <V>V</V>, <V>W</V>): 96 + 32 + 32 bytes. Only <V>PK</V> is needed, so encryption works offline. Whoever
          holds the round signature recovers <V>z</V> = <V>V</V> ⊕ <Vs v="H" s="2" />(<V>e</V>(<Vs v="σ" s={<V>r</V>} />, <V>U</V>)) and{" "}
          <V>k</V> = <V>W</V> ⊕ <Vs v="H" s="4" />(<V>z</V>), and accepts the result only if <Vs v="H" s="3" />(<V>z</V> ‖ <V>k</V>) ·{" "}
          <V>g</V>
          <sub>2</sub> = <V>U</V>. Both sides obtain the same mask through the bilinearity of the pairing:
        </p>
        <Eq n={4}>
          <V>e</V>(<Vs v="σ" s={<V>r</V>} />, <V>U</V>) = <V>e</V>(<V>s</V> · <Vs v="Q" s={<V>r</V>} />, <V>x</V> · <V>g</V>
          <sub>2</sub>) = <V>e</V>(<V>x</V> · <Vs v="Q" s={<V>r</V>} />, <V>PK</V>)
        </Eq>
        <p>
          <Vs v="H" s="2" /> and <Vs v="H" s="4" /> are SHA-256 with a protocol-specific domain tag, and <Vs v="H" s="3" /> hashes to the
          scalar field of the curve. The final check makes a modified ciphertext, or one made for another round or another network, be rejected
          instead of producing a wrong key.
        </p>

        <Sec id="construction">Construction</Sec>
        <h3>3.1 Key schedule</h3>
        <p>
          A capsule opening at round <V>R</V> combines two independent 256-bit keys: <Vs v="k" s="T" />, bound to time, and{" "}
          <Vs v="k" s="I" />, bound to the identity of the recipients. Let <V>h</V> be the public header of the capsule, serialised as canonical
          JSON, and IBE the encryption of (3):
        </p>
        <Eq n={5}>
          <Vs v="c" s="T" /> = IBE(<V>PK</V>, <V>R</V>, <Vs v="k" s="T" />), &nbsp;&nbsp; <V>a</V> = SHA-256(<V>h</V>)
        </Eq>
        <Eq n={6}>
          <V>DEK</V> = HKDF(<Vs v="k" s="T" /> ‖ <Vs v="k" s="I" />, salt = <V>a</V>), &nbsp;&nbsp; <V>C</V> = STREAM(<V>DEK</V>, <V>m</V>, <V>a</V>)
        </Eq>
        <p>
          HKDF follows RFC 5869 <Cite n={7} /> and STREAM is the chunked encryption of section 3.4. The header is the authenticated data, so
          changing the date, the networks, the policy or the metadata makes the capsule impossible to open. Decrypting <V>C</V> takes both
          halves of the key: <Vs v="k" s="T" /> is only obtained with <Vs v="σ" s={<V>R</V>} />, and only the recipients hold{" "}
          <Vs v="k" s="I" /> (Figure 1).
        </p>

        <figure>
          <KeyScheduleFigure />
          <figcaption>
            <b>Figure 1.</b> Key schedule with a single network. The time condition and the permission condition are combined into a single
            content key; without either of them the content is unreadable. With several networks, <Vs v="k" s="T" /> is split among them
            (section 3.2).
          </figcaption>
        </figure>

        <h3>3.2 Several networks: a t-of-n lock</h3>
        <p>
          The header lists one or more locks (up to 16), each with the full parameters of its network and the required round, and a threshold{" "}
          <V>t</V>. Since the description of each network travels in the capsule, the capsule is self-contained. With one network,{" "}
          <Vs v="k" s="T" /> is encrypted directly as in (5). With <V>n</V> networks, <Vs v="k" s="T" /> is split with Shamir's scheme{" "}
          <Cite n={4} /> into <V>n</V> shares with threshold <V>t</V>, and share <V>i</V> is encrypted to round <Vs v="R" s={<V>i</V>} /> of
          network <V>i</V>: the first round that network emits at or after the chosen moment. The capsule opens once <V>t</V> of the <V>n</V>{" "}
          networks have emitted their round.
        </p>
        <p>
          The threshold spreads trust. Opening early takes compromising <V>t</V> networks, and the capsule can still be opened if{" "}
          <V>n</V> − <V>t</V> of them stop emitting. If it is not given, <V>t</V> is a majority of the networks.
        </p>
        <p>
          When opening, a network the implementation already knows must match its pinned parameters exactly; an unknown network is only
          accepted if its <code>chainHash</code> is the hash of its parameters. The latter prevents forging a description, but says nothing about
          who runs that network: the application warns about it when inspecting the capsule.
        </p>
        <p>
          Any group of organisations can run its own network with the reference node (<code>chronos-beacon</code>). The group key is generated
          in a distributed ceremony, through an exchange of signed files, in which each member contributes a secret polynomial and checks its
          share against public commitments, so nobody, including whoever organises it, learns the key. Each contribution carries a proof that
          its author knows its own secret; without it, the last member to contribute could craft a group key it knows. At the end the members
          compare a fingerprint covering every public share, which exposes anyone who dealt different versions to different members. The node
          keeps no state beyond its key share, assembles each beacon from <V>t</V> verified partial signatures, and never signs a round whose
          time has not come by its own clock.
        </p>

        <h3>3.3 Permission policies</h3>
        <p>
          Table 1 summarises the three policies. In the threshold policy, <Vs v="k" s="I" /> is split with Shamir's scheme <Cite n={4} /> over
          GF(2<sup>8</sup>): a random polynomial of degree <V>m</V> − 1 with constant term <Vs v="k" s="I" /> is chosen, and each recipient{" "}
          <V>i</V> receives the point (<V>i</V>, <V>f</V>(<V>i</V>)) in its slot (section 3.6).
        </p>
        <Eq n={7}>
          <V>f</V>(<V>x</V>) = <Vs v="k" s="I" /> + <Vs v="a" s="1" />
          <V>x</V> + … + <Vs v="a" s={<><V>m</V>−1</>} />
          <V>x</V>
          <sup>
            <V>m</V>−1
          </sup>
        </Eq>
        <div className="table-wrap overflow-x-auto">
          <div className="caption !mt-0 mb-2">
            <b>Table 1.</b> Permission policies.
          </div>
          <table>
            <thead>
              <tr>
                <th>Policy</th>
                <th>
                  <Vs v="k" s="I" />
                </th>
                <th>Who opens once the time lock is met</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Public</td>
                <td>empty</td>
                <td>anyone</td>
              </tr>
              <tr>
                <td>Recipients</td>
                <td>sealed to each recipient</td>
                <td>
                  any of the <V>n</V> recipients
                </td>
              </tr>
              <tr>
                <td>m-of-n threshold</td>
                <td>split with Shamir</td>
                <td>
                  <V>m</V> cooperating recipients
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <h3>3.4 Chunked content encryption</h3>
        <p>
          The content is encrypted with the STREAM construction <Cite n={9} />: it is cut into 64 KiB chunks and each chunk is encrypted with
          AES-256-GCM under <V>DEK</V>, with <V>a</V> as authenticated data and a nonce made of a random 7-byte prefix, the chunk number and a
          "last chunk" flag. The flag makes truncating, reordering or extending the ciphertext fail authentication. Large content can thus be
          sealed and opened without holding it all in memory; when opening as a stream, every chunk delivered is already authenticated, but the
          result is only valid if the stream ends without error.
        </p>
        <p>
          What gets encrypted is a frame: a format marker, the commitment salt <V>ρ</V> (section 4.2), the file name and type, and the content.
          The file name is therefore encrypted. The ciphertext can travel inside the capsule or separately, at a URI; either way the capsule
          records its size and SHA-256.
        </p>

        <h3>3.5 Integrity and authorship</h3>
        <p>
          The capsule identifier is the SHA-256 of its header, the time locks, the key slots and the hash of the encrypted content. The author
          can sign it with Ed25519. Opening checks, in this order: the identifier, the size and hash of the encrypted content, the author
          signature, the permission slot, the description of each network, the BLS signature of each beacon, the final equality of decryption
          (3), the authentication of each chunk and, last, the public commitment of section 4.2.
        </p>

        <h3>3.6 Identities and their custody</h3>
        <p>
          An identity is a 32-byte seed from which an Ed25519 signing key (authorship) and an X-Wing key (receiving) are derived, the latter
          through HKDF. X-Wing <Cite n={13} /> combines X25519 and ML-KEM-768, the lattice-based key-encapsulation mechanism standardised in
          FIPS 203 <Cite n={12} />, so that the shared secret stays secret as long as either of the two holds. Each recipient receives its part
          of <Vs v="k" s="I" /> in a slot: a 1120-byte X-Wing encapsulation and, under a key derived from the resulting secret with HKDF, the
          AES-256-GCM encryption of the part.
        </p>
        <p>
          An identity has two public forms. The short key <code>chronos1…</code> holds the Ed25519 key and a checksum; it names the identity in
          capsules, and the fingerprint shown to users comes from it. The recipient key <code>chronospq1…</code>, about 1700 characters long,
          adds the X-Wing public key (1216 bytes) and an Ed25519 signature over it. That signature prevents anyone from pairing another person's
          short key and fingerprint with an X-Wing key of their own. A capsule can only be sealed to recipient keys.
        </p>
        <p>
          The seed can be stored in a file protected with a passphrase: the key is derived with scrypt <Cite n={10} /> (<V>N</V> = 2
          <sup>17</sup>, <V>r</V> = 8, <V>p</V> = 1) and encrypts the seed with AES-256-GCM, with the public key as authenticated data. This
          application stores identities in the browser and can encrypt them the same way; the passphrase is then asked once per session and the
          decrypted keys exist only in memory. Without a passphrase, the seeds are stored unencrypted in the browser. The recipient key is stored
          in the clear next to the encrypted seed, so it can be shared without the passphrase.
        </p>

        <Sec id="onchain">On-chain execution layer</Sec>
        <p>
          A contract cannot keep secrets, so the chain does not control decryption. It controls execution: what happens when information is
          revealed.
        </p>
        <h3>4.1 Beacon verification</h3>
        <p>
          The <code>BeaconOracle</code> contract serves a single network, whose group key is fixed at deployment. It accepts the signature of a
          round from anyone and verifies it with the EIP-2537 precompiles <Cite n={8} />: it computes <V>H</V>(SHA-256(<V>r</V>)) following
          RFC 9380 and checks the pairing equation
        </p>
        <Eq n={8}>
          <V>e</V>(<Vs v="σ" s={<V>r</V>} />, −<V>g</V>
          <sub>2</sub>) · <V>e</V>(<V>H</V>(SHA-256(<V>r</V>)), <V>PK</V>) = 1
        </Eq>
        <p>
          The contract tests require submitting a beacon to cost less than 300,000 gas. Once round <V>r</V> is verified, every earlier round
          counts as reached, and the SHA-256 of the signature becomes available as the randomness of the round. On chains without EIP-2537 the
          oracle can be deployed in clock mode, which also counts a round as reached once the block timestamp passes (2).
        </p>
        <h3>4.2 Commitment registry</h3>
        <p>
          When sealing, the author can register in <code>ChronosRegistry</code> a commitment to the content, with a random salt <V>ρ</V> kept
          inside the ciphertext:
        </p>
        <Eq n={9}>
          <V>c</V> = keccak256(<V>ρ</V> ‖ <V>d</V>), &nbsp;&nbsp; <V>d</V> ∈ {"{"} SHA-256(<V>m</V>), <V>m</V> {"}"}
        </Eq>
        <p>
          The block in which <V>c</V> is registered proves that the content already existed at that date. The registry key is
          keccak256(sender ‖ identifier), which prevents front-running by copying the transaction. Each registry follows one oracle, that is,
          one network: a round of that network is registered, and after it anyone can call <code>reveal(ρ, d)</code>. The contract checks the
          round and the commitment and calls the contract attached to the capsule, if any; if that contract fails, the reveal still stands and
          anyone can retry the call.
        </p>
        <h3>4.3 Sealed-bid auctions</h3>
        <p>
          In <code>ChronosSealedBidAuction</code> each bidder publishes a commitment <code>keccak256(bidder, amount, salt)</code>, the time-lock
          encryption of the same data to the closing round, and a deposit covering the bid. The deposit is public, so a bidder who wants to hide
          the amount deposits more. Nobody, the seller included, can decrypt a bid before the closing round; after it, anyone can decrypt an
          honest bid and reveal it. The rules are:
        </p>
        <ul>
          <li>
            <b>Early close.</b> Bids stop being accepted a margin of time before the closing round (at least 30 s), so no transaction can get
            in once the beacon is public.
          </li>
          <li>
            <b>Reveal window.</b> It starts when the closing round is recorded as reached on-chain and lasts a period set at deployment (at
            least one hour). Within it, anyone can reveal any bidder's bid. The highest valid bid wins; on a tie, the earlier one.
          </li>
          <li>
            <b>Forfeit.</b> The contract cannot check that a ciphertext matches its commitment, so a bidder could post a useless ciphertext and
            decide later whether to reveal. To make that worthless, a bid nobody reveals within the window forfeits its whole deposit. The money
            goes to a recipient set at deployment, which can never be the seller; if it is the zero address, it stays locked forever. An honest
            bidder runs no risk: they know their amount and salt and can reveal themselves.
          </li>
          <li>
            <b>Per-bidder settlement.</b> Closing the auction has a fixed cost, whatever the number of bids. Afterwards each bidder's refund is
            credited separately (the winner gets back the deposit minus the bid) and each account withdraws its own funds.
          </li>
        </ul>
        <h3>4.4 Relayer</h3>
        <p>
          The <code>@guiamia/chronos-keeper</code> relayer automates these tasks: it submits the needed beacon to the oracle, opens registered public
          capsules and calls <code>reveal</code>, and in auctions it decrypts each bid, reveals it and closes the auction when the window ends.
          It does not reveal a capsule whose registered round precedes its real opening. It has no privileges, so if a relayer fails, another
          participant can do the same job (Figure 2).
        </p>

        <figure>
          <LifecycleFigure />
          <figcaption>
            <b>Figure 2.</b> Lifecycle of a capsule. Sealing needs no network; the registration fixes its existence at block{" "}
            <Vs v="T" s="0" />; from round <V>R</V> on, anyone can reveal and execute.
          </figcaption>
        </figure>

        <Sec id="security">Security analysis</Sec>
        <p>
          Confidentiality before opening rests on two assumptions. The first is about trust: for a capsule with threshold <V>t</V>, there must
          not be <V>t</V> networks in each of which a threshold of operators colludes. The second is cryptographic: the encryption of (3) is
          secure against chosen-ciphertext attacks (CCA) in the random-oracle model if the bilinear Diffie-Hellman problem is hard in BLS12-381{" "}
          <Cite n={3} />. Confidentiality after opening, against non-recipients, rests on X-Wing and AES-256-GCM. Table 2 lists the attacks
          considered.
        </p>
        <p>
          An adversary with a large enough quantum computer would compute the discrete logarithm of a network's group key and, with it, the
          signature of any future round: the time condition stops holding, including for capsules stored today. For a public capsule that is
          enough to open it. For a capsule with recipients it is not, because <Vs v="k" s="I" /> stays protected by ML-KEM-768; the quantum
          adversary would only bring the opening forward for the recipients themselves. AES-256, SHA-256 and HKDF keep about 128 bits of
          security against Grover's algorithm. Author signatures (Ed25519) could be forged. No threshold identity-based encryption that is
          post-quantum and practical is known, so the time condition has no replacement today.
        </p>
        <div className="table-wrap overflow-x-auto">
          <div className="caption !mt-0 mb-2">
            <b>Table 2.</b> Attacks considered and outcome.
          </div>
          <table>
            <thead>
              <tr>
                <th>Attack</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {[
                ["Changing the date, networks or policy in the header", "the identifier does not match and AES-GCM authentication fails"],
                ["Swapping one time lock for another", "the identifier does not match and, even if recomputed, decryption fails"],
                ["Declaring a known network with another public key", "rejected: the parameters must match the pinned ones"],
                ["Truncating, reordering or extending the encrypted content", "the hash does not match and chunk authentication fails"],
                ["A relay delivering a false beacon", "local BLS verification rejects it and another relay is tried"],
                ["Opening the capsule early with all the recipients", "impossible: the time key is missing"],
                ["Copying the browser storage or an identity file", "with a passphrase, only a scrypt + AES-GCM ciphertext is obtained"],
                ["Recipient key with another person's fingerprint and the attacker's ML-KEM key", "rejected: the X-Wing key must be signed by the identity it names"],
                ["Storing the capsule and breaking X25519 later with a quantum computer", "the slot also requires breaking ML-KEM-768"],
                ["Registering the same capsule first by copying the transaction", "the registry key depends on the sender"],
                ["A bidder posting a useless ciphertext to decide later whether to reveal", "if nobody reveals the bid within the window, the deposit is forfeited"],
                ["A seller who wants bids to stay hidden", "gains nothing: forfeited deposits never go to the seller"],
                ["Bidding once the closing beacon is public", "bidding closes a margin before the round"],
                ["Flooding the auction with bids to block closing", "closing has a fixed cost and settlement is per bidder"],
              ].map(([a, r]) => (
                <tr key={a}>
                  <td>{a}</td>
                  <td>{r}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <Sec id="applications">Applications</Sec>
        <p>
          The less the parties trust one another, the more the protocol adds. The most direct case is sealed-bid auctions and tenders on a
          blockchain, where everything published is visible: with bids encrypted to the closing round, nobody can read them or front-run them,
          and the contract of section 4.3 settles them without a trusted auctioneer. Votes that must stay secret until the close, and games that
          unlock content for every player at once, with the verifiable randomness of <code>BeaconOracle</code>, follow the same pattern.
        </p>
        <p>
          Off-chain, simultaneous opening serves to distribute an exam to several sites in advance, to publish embargoed results, or to fix the
          disclosure date of a vulnerability without depending on its author staying available. Registering only the commitment (9) proves,
          without revealing anything, that a prediction or a discovery existed at a given date.
        </p>
        <p>
          Long horizons, such as letters to heirs or time capsules, are possible but depend most on the limitations of the next section: the
          networks must keep emitting for years and the capsule cannot be revoked. The <code>ChronosWill</code> contract covers the funds with
          an inactivity switch; the letter should be locked to several networks and also kept by conventional means.
        </p>

        <Sec id="limitations">Limitations</Sec>
        <ul>
          <li>
            <b>Irrevocability.</b> A sealed capsule will open at its round. It cannot be cancelled or postponed.
          </li>
          <li>
            <b>The author knows the content.</b> The protocol prevents opening the capsule, not the author keeping an unencrypted copy.
          </li>
          <li>
            <b>Public metadata.</b> The title, description, date, networks, size and list of recipients are visible. The file name and the
            content are not.
          </li>
          <li>
            <b>Trust in each network.</b> Whoever gathers the operator threshold of a network can sign its future rounds, and a public key does
            not reveal how many operators stand behind it. A capsule bound to a network you do not know is worth what that network is worth.
          </li>
          <li>
            <b>Availability.</b> <V>t</V> of the capsule's <V>n</V> networks (the only one, if there is just one) must keep emitting rounds,
            and the capsule file must be kept.
          </li>
          <li>
            <b>Own implementation.</b> Encryption to a round is code written for this protocol on top of @noble/curves, not a time-lock library
            already deployed by third parties.
          </li>
          <li>
            <b>Passphrases.</b> A forgotten passphrase cannot be recovered: the identity encrypted with it is lost, and with it access to its
            capsules. A weak passphrase protects little even though the derivation is costly.
          </li>
          <li>
            <b>Quantum computers.</b> The time condition (BLS12-381) and author signatures do not resist a large enough quantum computer; the
            recipient slots do (section 5). A public capsule should not hold secrets with long horizons.
          </li>
        </ul>

        <Sec id="conclusion">Conclusion</Sec>
        <p>
          The reference implementation (SDK, command line, beacon node, contracts and relayer) accompanies this paper. Three problems remain
          open. A network cannot renew its members without changing its key, which limits long horizons; proactive resharing would solve it
          without touching existing capsules. The time condition is not post-quantum, and the practical alternative, a second symmetric lock,
          gives up offline sealing. And a contract cannot check that a ciphertext matches its commitment, hence the forfeit in the auction. The
          design document for the next version develops these proposals.
        </p>

        <h2 id="references" className="scroll-mt-24">
          References
        </h2>
        <ol className="!ml-0 list-none space-y-2 font-sans text-sm leading-relaxed text-fg-muted">
          {[
            "League of Entropy. drand: distributed randomness beacon (quicknet public network). https://drand.love",
            "N. Gailly, K. Melissaris, Y. Romailler. tlock: Practical Timelock Encryption from Threshold BLS. IACR Cryptology ePrint Archive, 2023/189.",
            "D. Boneh, M. Franklin. Identity-Based Encryption from the Weil Pairing. CRYPTO 2001, LNCS 2139.",
            "A. Shamir. How to Share a Secret. Communications of the ACM, 22(11), 1979.",
            "R. Rivest, A. Shamir, D. Wagner. Time-lock puzzles and timed-release crypto. MIT/LCS/TR-684, 1996.",
            "A. Faz-Hernández, S. Scott, N. Sullivan, R. Wahby, C. Wood. RFC 9380: Hashing to Elliptic Curves. IETF, 2023.",
            "H. Krawczyk, P. Eronen. RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF). IETF, 2010.",
            "A. Vlasov, K. Olson, A. Stokes, A. Sanso. EIP-2537: Precompile for BLS12-381 curve operations. Ethereum Improvement Proposals.",
            "V. T. Hoang, R. Reyhanitabar, P. Rogaway, D. Vizár. Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance. CRYPTO 2015, LNCS 9215.",
            "C. Percival, S. Josefsson. RFC 7914: The scrypt Password-Based Key Derivation Function. IETF, 2016.",
            "P. Miller. noble-curves: elliptic curve cryptography in JavaScript. https://github.com/paulmillr/noble-curves",
            "NIST. FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard. 2024.",
            "D. Connolly, P. Schwabe, B. Westerbaan. X-Wing: general-purpose hybrid post-quantum KEM. IETF, draft-connolly-cfrg-xwing-kem.",
          ].map((r, i) => (
            <li key={i} id={`ref-${i + 1}`} className="grid scroll-mt-24 grid-cols-[2rem_1fr]">
              <span className="text-brand">[{i + 1}]</span>
              <span>{r}</span>
            </li>
          ))}
        </ol>
      </article>
    </div>
  );
}

/** SVG text with a subscript, e.g. k_T or σ_R. */
const SubText = ({ base, sub }: { base: string; sub?: string }) => (
  <>
    {base}
    {sub && (
      <tspan fontSize="0.72em" dy="4">
        {sub}
      </tspan>
    )}
  </>
);

function KeyScheduleFigure() {
  const box = (x: number, y: number, w: number, title: ReactNode, sub: ReactNode, accent = false) => (
    <g transform={`translate(${x} ${y})`}>
      <rect width={w} height={64} rx={10} fill={accent ? "#eef6dc" : "#ffffff"} stroke={accent ? "#5a7a24" : "#c9cfbf"} />
      <text x={w / 2} y={27} textAnchor="middle" fontFamily="Source Serif 4, serif" fontStyle="italic" fontSize="17" fill={accent ? "#45601a" : "#1b2433"}>
        {title}
      </text>
      <text x={w / 2} y={48} textAnchor="middle" fontFamily="Roboto, sans-serif" fontSize="12" fill="#4f5548">
        {sub}
      </text>
    </g>
  );
  const arrow = (x1: number, y1: number, x2: number, y2: number) => (
    <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="#5a7a24" strokeWidth="1.5" markerEnd="url(#arr)" />
  );
  return (
    <svg viewBox="0 0 640 250" className="h-auto w-full" role="img" aria-label="Key schedule diagram">
      <defs>
        <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0 0L10 5L0 10z" fill="#5a7a24" />
        </marker>
      </defs>
      <text x="10" y="22" fontFamily="Roboto, sans-serif" fontSize="11" fontWeight="600" letterSpacing="1.2" fill="#767c6f">
        TIME CONDITION
      </text>
      {box(10, 32, 170, <SubText base="σ" sub="R" />, "network signature of round R")}
      {arrow(180, 64, 228, 64)}
      {box(232, 32, 150, <SubText base="k" sub="T" />, "encrypted to round R")}
      <text x="10" y="142" fontFamily="Roboto, sans-serif" fontSize="11" fontWeight="600" letterSpacing="1.2" fill="#767c6f">
        PERMISSION CONDITION
      </text>
      {box(10, 152, 170, "recipients", "X-Wing or m-of-n Shamir")}
      {arrow(180, 184, 228, 184)}
      {box(232, 152, 150, <SubText base="k" sub="I" />, "empty if public")}
      {arrow(382, 64, 440, 112)}
      {arrow(382, 184, 440, 140)}
      {box(
        444,
        94,
        186,
        "DEK",
        <>
          HKDF(k<tspan fontSize="0.75em" dy="3">T</tspan>
          <tspan dy="-3"> ‖ k</tspan>
          <tspan fontSize="0.75em" dy="3">I</tspan>
          <tspan dy="-3">, a)</tspan>
        </>,
        true,
      )}
      <text x="537" y="190" textAnchor="middle" fontFamily="Roboto, sans-serif" fontSize="12" fill="#4f5548">
        chunked AES-256-GCM
      </text>
      <text x="537" y="207" textAnchor="middle" fontFamily="Roboto, sans-serif" fontSize="12" fill="#4f5548">
        encrypts the content and
      </text>
      <text x="537" y="224" textAnchor="middle" fontFamily="Roboto, sans-serif" fontSize="12" fill="#4f5548">
        authenticates the header
      </text>
      {arrow(537, 158, 537, 174)}
    </svg>
  );
}

function LifecycleFigure() {
  const stops = [
    { x: 40, t: "Seal", d: "offline", top: true },
    { x: 200, t: "Register", d: "block T₀", top: false },
    { x: 380, t: "Round R", d: "network publishes the signature", top: true },
    { x: 560, t: "Reveal", d: "reveal + contract", top: false },
  ];
  return (
    <svg viewBox="0 0 620 150" className="h-auto w-full" role="img" aria-label="Timeline of a capsule lifecycle">
      <line x1="40" y1="75" x2="380" y2="75" stroke="#1b2433" strokeWidth="2" strokeDasharray="5 5" />
      <text x="120" y="98" textAnchor="middle" fontFamily="Roboto, sans-serif" fontSize="11" fill="#767c6f">
        nobody can open
      </text>
      <line x1="380" y1="75" x2="560" y2="75" stroke="#80a43e" strokeWidth="3" />
      {stops.map((s) => (
        <g key={s.t}>
          <circle cx={s.x} cy="75" r="7" fill={s.x >= 380 ? "#80a43e" : "#1b2433"} stroke="#fff" strokeWidth="2" />
          <text x={s.x} y={s.top ? 40 : 112} textAnchor="middle" fontFamily="Roboto, sans-serif" fontSize="13" fontWeight="700" fill="#1c1f17">
            {s.t}
          </text>
          <text x={s.x} y={s.top ? 56 : 128} textAnchor="middle" fontFamily="Roboto, sans-serif" fontSize="12" fill="#4f5548">
            {s.d}
          </text>
        </g>
      ))}
    </svg>
  );
}
