# QSAVE BIP Suite

**Status:** Draft suite for public review, 11 December 2026. The reference implementation is at https://github.com/QSAVE/bitcoin-qsave, branch `qsave`; each draft names the commit it describes.

**Track position:** **Alternative to BIP 361 and Hourglass** — not an extension, not a co-activation target, not a Phase B rescue implementation.

## What this suite is

Four coordinated drafts for a **QSAVE track**, and a fifth, the P2MR zk-STARK draft, which is unrevised and outside the emergency deployment. Of the four, three are Layer: Consensus; the watermark and factor-registry draft is an application-layer specification whose immutable entries become consensus-relevant only when a consensus BIP pins them. The P2MR draft is Layer: Consensus. Layer is not the same as deployment: activation is modular. The emergency deployment is three things that activate together: conditional spending, protective recovery and the seed-derivation factor. See the activation note below.

| Draft | Version | Role |
|---|---|---|
| [`bip-qsave-conditional-spending.mediawiki`](./bip-qsave-conditional-spending.mediawiki) | 0.4.15 | Universal classification of every spent input: post-quantum native, automatic second factor, or protective recovery. Holds the witness carrier, the pay-to-anchor rule, the activation rule, the coverage table of 25 kinds of coin and the section on Lightning channels |
| [`bip-qsave-watermarks.mediawiki`](./bip-qsave-watermarks.mediawiki) | 0.3.20 | Application-layer Quantum Watermarks and Automatic-Factor Registry; does not itself activate consensus rules. Holds the registry entries for the seed-derivation factor and for the registered route, the multisignature second factor, the anchor index as built, the direct-spend rule for every script, which is admitted and is not in the reference implementation, and committed-key addresses, which are ruled and not yet implemented |
| [`bip-qsave-seed-derivation-factor.mediawiki`](./bip-qsave-seed-derivation-factor.mediawiki) | 0.1.16 | The seed-derivation automatic second factor: a zero-knowledge proof that the seed controlling a spent legacy script also derives the committed authority |
| [`bip-qsave-protective-recovery.mediawiki`](./bip-qsave-protective-recovery.mediawiki) | 0.3.19 | Protective-recovery outputs, the shape of a transfer to recovery, owner release, the control structure of the recovery pool, release on evidence to one claimant or to 2 to 8, the veto, and the limits for tokens that other protocols attach to a coin |
| `bip-qsave-p2mr-zkstark.mediawiki` (kept outside this folder) | 0.2.4, unrevised | One candidate post-quantum-native path on BIP 360 P2MR. Outside the emergency deployment |

Reading order: **conditional spending → watermarks → seed-derivation factor → protective recovery → P2MR zk-STARK**.

The emergency deployment admits two automatic second factors.

| Second factor | What the owner does in advance | How the spend is authorized |
|---|---|---|
| Seed-derivation factor | Nothing | A zero-knowledge proof, carried as witness data, that one seed derives both the committed authority and the spent script. The reference implementation covers P2PKH, P2SH-P2WPKH and P2WPKH; the Taproot key path has its own geometry at 2^17 rows and is in the reference implementation |
| Registered route, QD5 Profile S | Records a 68-byte commitment to a hash-based key derived from the seed, mined no later than the advance registration end height | An SLH-DSA (FIPS 205) signature under that key |

The registered route also serves every plain m-of-n P2SH and P2WSH multisignature script. Each signer registers one record from that signer's own seed, and a spend carries a Profile S signature from each signer whose ordinary signature it carries (ruling of 10 December 2026).

The SLH-DSA parameter set is SLH-DSA-SHA2-128s. The suite names SLH-DSA for what QD5 Profile S itself uses. The post-quantum signature standard for Bitcoin outputs is the subject of BIP 360 and is outside this suite. QD5 Profile I, the independent authority for sources with no seed, is outside the emergency deployment; its reference code implements ML-DSA-87 and would have to move to SLH-DSA first.

A registry entry is `OPTIONAL` or `MANDATORY`. Both factors above are `OPTIONAL` entries: either may authorize a normal spend when supplied. Making a factor mandatory for a source class requires a later consensus deployment that marks it through the conditional-spending policy.

Licensing note (26 October 2026): the registry interface and the QD3 and QD4 factors are
licensed to the Foundation under the Protocol-Critical IP License. QD5 is a QKey factor
offered through that interface on QKey's own terms while it is optional; see the QD5
reference SPEC §7. Nothing in this suite requires QD5.

## Hard rules of this track

| Rule | QSAVE suite |
|---|---|
| Signature sunset | **None** |
| BIP 361 Phase A / Phase B | **Not implemented** |
| Residual burn (“remain unspendable”) | **None** — protective recovery in perpetuity |
| Hourglass / throttled classical spend | **Rejected** — MUST NOT co-activate |
| BIP 360 (P2MR) | **Not a dependency of the base.** Required only by the separately activated P2MR draft, as a migration destination type |
| BIP 361 / Hourglass | **Prior art for contrast only** |
| Coin movement | **None required.** Every coin stays where it is; the suite has no rotation factor |

After enforcement, every unmigrated spend either:

1. uses an activated post-quantum-native path,
2. supplies a consensus automatic second factor (the seed-derivation proof or the registered route),
3. sends all spendable value to recognized protective recovery.

Missing a deadline never burns a coin.

A coin with no seed phrase behind it has no automatic factor in the emergency deployment: pay-to-public-key outputs such as the early outputs commonly associated with Satoshi, multisignature outputs whose signers did not each register in advance, and arbitrary scripts. Such a coin enters protective recovery and leaves it by release on evidence.

An owner's release from protective recovery needs no proof that the destination belongs to the same wallet. The owner's second factor signs the exact release transaction, outputs included.

## Relationship to earlier QSAVE documents

An earlier application-layer draft described the QD3 record format with a signalling and claims framework. QD4 supersedes QD3 for new registrations, and existing QD3 records remain evidence. QD5 Profile S specifies the registered route. This suite is the consensus direction that rejects sunsets, residual burns, and Hourglass.

## Relationship to BIP 361 (alternative, not complement)

BIP 361 proposes Phase A (stop sending to vulnerable types), Phase B (restrict legacy spends with a rescue protocol), residual permanent unspendability for coins that cannot satisfy rescue, and optional Hourglass for P2PK.

QSAVE does **not**:

- implement or extend that sunset,
- act as “the rescue BIP-361 defers,”
- leave residual coins burned, or
- allow Hourglass throttling of classical first-factor spends.

QSAVE **does**:

- use knowledge-asymmetry style proofs (seed/root, watermarks) as **universal automatic factors**, not as a time-boxed escape from a burn,
- keep protective recovery available **forever** when no factor exists,
- depend on BIP 360 only in the separately activated P2MR draft, as a post-quantum migration container.

## Public list posts

- v1 bitcoindev RFC (already posted): complementary-to-BIP-361 framing — **historical**
- v2: alternative-track framing matching this suite

## Activation note

**Activation is modular.** The suite is not one deployment, and "five drafts" is not "five activations".

| What | Deploys | Why |
|---|---|---|
| **Conditional spending + protective recovery + the seed-derivation factor** | **Together — the emergency deployment** | Conditional spending sends a factorless spend to protective recovery, so it cannot enforce without a recognized destination; its profile pins `recovery_profile_hash`, and the recovery draft requires its initial profile to be published before the enforcement height. Nothing enters protective recovery unless conditional spending is enforcing. The seed-derivation factor switches on at the same height, so a holder with a seed phrase for a supported source family can make a normal spend from the first enforced block. |
| **Watermarks and the automatic-factor registry** | **Never on its own** | Application layer. It defines registry artifacts and does not itself activate any factor; the deployment pins the registry it accepts by hash. The draft holds the registry entry that admits the seed-derivation factor and the entry for the registered route, each with its unfixed fields marked TBD. |
| **P2MR zk-STARK** | **Outside the emergency deployment** | Its own soft fork, assigning an `OP_SUCCESSx` byte and a proof profile, and it requires BIP 360 to be active on the same network. The emergency deployment does not require it: conditional spending needs no post-quantum-native path to exist, and treats an input as unmigrated by default when none matches. |

Consequences worth stating, because a reader who assumes co-activation of all five will get each of them wrong:

- **The emergency deployment has no BIP 360 dependency.** Conditional spending 0.3.9 removed it. BIP 360 is a dependency of the P2MR draft alone.
- **A network can run the emergency deployment with an empty post-quantum-native registry.** Every input is then unmigrated, and every spend needs a factor or goes to protective recovery.
- **New factors do not need a new soft fork each time** — they need a registry entry admitted through the approval route the watermarks draft defines, which for a consensus-automatic entry still means a consensus deployment or an already-activated extension mechanism.

The deployment pins its companions by hash — `automatic_factor_registry_hash`, `recovery_profile_hash`, `post_quantum_native_registry_hash`, cost and test-suite IDs — so editing a draft, a website or a wallet registry after activation cannot change transaction validity.

Rulings of 9 December 2026 now in the drafts: the paired proof transaction is the carrier; a malformed proof in the Optional stage is invalid by consensus; every factor binds the spend's transaction identifier; a veto lapses unless a second holder confirms it; activation is signalled with lock-in at fixed heights; the block-template rule is optional for pool software; the parameter set is SLH-DSA-SHA2-128s; a spend of a recovery output requires a release record from the optional height; the Taproot key path is a geometry of its own; and Lightning channel holders have a route into recovery.

Rulings of the evening of 9 December 2026: a registered Taproot input is authorized by the registered factor, and a node places no constraint on which Taproot path the input executes, a ruling confirmed on 10 December 2026; the registered-commitment rule is withdrawn, and the seed proof stands with no registration; recovered coins are held and are not disposed of; and when a verifier can give no verdict on a block the node retries and then stops, and does not mark the block invalid.

Rulings of 10 December 2026: a factorless transfer to recovery has one input and one recovery output, and a second form has several inputs that each pay their own recovery output at the same position for their full value less their share of the fee, while a spend that carries a second factor is unrestricted; registered Taproot inputs stay as built; an owner with a valid second factor can take a coin back while a pool release of it is pending, and a deployment profile requires this; and the multisignature second factor is admitted for every plain m-of-n P2SH and P2WSH script, with one record for each signer from that signer's own seed. The two forms of a transfer to recovery and the owner's release of a pending output are built in the reference implementation.

Three more rulings of 10 December 2026 are in the drafts. The mover of a coin to recovery may set the entry's nonce to a hash commitment to the mover's own quantum-safe key and prove the move afterwards; the transfer pays the mover nothing, and payment is outside consensus. A transfer to recovery may include fee-only inputs that already carry a valid second factor and produce no recovery output; this is built in the reference implementation, and the drafts state its layout as built. The end of registration is called "advance registration ends": it is the last block at which a new registration is accepted, registrations made before then stay valid, and an owner who has not registered spends by the seed proof where it applies or recovers the coin via recovery.

Further rulings of 10 December 2026 are in the drafts. Advance registration ends at its own height, set separately from the activation heights. A wallet never sends the seed, the proof witness, a private key or anything from which they can be computed to another device or service to have a proof made; a seed proof is made on the device that holds the seed, and a device that cannot make one uses the registered signing key. The direct-spend rule for every script is admitted: a key record, a script record, the interpreter's report of the keys that signed, derived-key templates and joint records for shared keys. It is proposed work that is not in the reference implementation. Two independent reviews of a prototype found that a party named in a shared script could take the coin through a script record and through release from recovery; both routes were then closed in the prototype, and the rule is held back from the first public release until its open findings are fixed and it has passed the audit. A spend path that checks no signature may be spent directly, with legacy P2SH forms and P2SH-P2WSH wrappers staying via-recovery; the pay-to-anchor part is built in the reference implementation, and the rest is not. The parameter set is SLH-DSA-SHA2-128s alone, and a faster set is decided after Lightning developers respond.

Built, and stated in the drafts as the code states it: the source descriptor of a bare non-standard script leaves out the scriptSig, and a release record or claim certificate above 3,200 bytes travels in the witness of the proof transaction, up to 200,000 bytes, so both kinds of source enter recovery and leave it; a pay-to-anchor output is spent with no second factor, and relay policy leaves the carrier output out of the dust a child must spend; the factorless inputs of one transfer to recovery spend one script; each coin's first satoshi stays in its own recovery output; a release from recovery may hold fee-only inputs after its recovery inputs; a pool release pays 2 to 8 claimants; and owner release by seed proof is admitted.

Ruled and not yet implemented, each marked so in the drafts and none stated as current behaviour: a release record limit for any Taproot leaf that fits in a block; one anchor output on a transfer to recovery; the first satoshi of a recovery output under two satoshis going to the destination; the change of the pool's keyholders, with its settings; one signature for a signer's inputs, multisignature included, and key sharing at registration; committed-key addresses for new coins, which yield to a native quantum-safe address type when Bitcoin adopts one; and a dividing output on a release. Message signing with the registered key will be a proposal of its own.

Known limits stated in the drafts: a paired spend cannot use version 3 relay in the first release; a token in the last satoshis of a coin goes to the miner with the coin's own fee, within the fee limits; a token that RGB, Taproot Assets, Open Assets or Colu seals to a coin is lost under that protocol's rules when the coin goes via-recovery, and the recovery draft says what each holder should do; a coin of another script does not ride along in a many-coins transfer; and a Taproot coin sent to recovery through a leaf above 100,000 bytes has no release route in the reference implementation today.

The four drafts are checked against the reference implementation, rule by rule. They state which weight each recovery fee limit uses, the place of a fee-only input under the first-satoshi rule, every reject reason of a transfer to recovery, the pay-to-anchor script by its bytes, the byte layout of the claim certificate in versions 3 and 4, and the amounts of a release on evidence. Two known limits of the reference implementation are stated as open items: a coin whose executed path exceeds 100,000 bytes, a Taproot leaf or the witness of an unknown witness program, enters recovery and has no release route; and a factorless coin of zero value has no valid transfer to recovery. The direct-spend rule for every script stays proposed work outside the reference implementation and outside this release.

The speed and memory figures in the drafts are those of a quiet-machine measurement of 10 December 2026. The Taproot proof cost stays as ruled on 9 December 2026, and whether the measurement confirms it is an open item.

Open deployment values, each stated in the drafts with what it waits for: the advance registration end height [a block height in the past / a height announced ahead of activation]; the activation bit, threshold, period, start and heights; the witness version of the carrier; the per-block proof cost ceiling; the groups, thresholds, levels, delays, veto holders, confirmation period and rate limit of the recovery pool; the rule for a captured keyholder group and the source of pool fees; the hiding bar for the seed proof; the byte values of the multisignature second factor, which are proposed; the limit `cap / n` on each input's share of the fee in the second form of a transfer to recovery, which is proposed; the byte values of the direct-spend rule (source profiles `0x03` and `0x04` and the key-type tags), which are proposed; the format of a Lightning state receipt, which is proposed; the refusal of a pay-to-anchor input in a transfer to recovery, which is proposed; the bearer of a lapsed veto's fee among several claimants, which is proposed; the release record limits for a large Taproot leaf; the position and value rule of an anchor output on a transfer to recovery; the largest control structure a pool change may carry; the cost row of one opening under the group factor; and every encoding of committed-key addresses, of the group factor and of the dividing output, which are proposed. Text in the drafts that describes a default of the reference implementation is marked proposed.

Exact encodings, heights, keys, proof profiles, and test vectors remain **TBD** until fixed for a numbered BIP submission.

## License

Suite drafts: BSD-3-Clause (headers in each file).
