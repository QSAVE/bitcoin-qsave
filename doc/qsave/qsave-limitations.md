# QSAVE: limits of the rule as built

QSAVE moves no coins, burns none and freezes none. A spend needs a second
factor, and a spend that has none can only send the coin to protective
recovery, where it stays its owner's. This document lists what the rule as
built in this tree leaves open. It replaces the earlier "accepted
limitations", which described a design that froze six script classes and told
holders to rotate. That design is removed, and under the universal rule below
every coin has a valid spend.

Each limit names the file it was read from. `doc/qsave-migration.md` says
what a holder does, and `doc/qsave/qsave-pq-comparison.md` lists every script
type with the factors built for it.

## Summary

| # | Limit | Who it touches | What happens |
|---|---|---|---|
| 1 | The optional window is a rehearsal | Every coin until the mandatory height | A spend with one factor is valid until then |
| 2 | Some script types have no factor yet | Pay-to-public-key, Taproot outputs with a script tree, bare scripts, unknown witness versions, scripts other than plain multisignature | Their first spend after the mandatory height goes to recovery |
| 3 | A key the seed proof does not cover, with no registration | Imported keys; wallets with a 16- or 32-byte BIP32 seed, such as Bitcoin Core's; keys on other paths | The coin leaves recovery through the pool's release on evidence |
| 4 | A recovery output on a chain that ignores the rule | Coins in recovery, on a node or chain that has not adopted QSAVE | Anyone can spend it there |
| 5 | Transactions signed in advance | Lightning commitments, any pre-signed spend | Valid after switch-on only with the factor, or if it pays recovery |
| 6 | The pool pays one destination a release | Two claimants to one recovery output | They agree a destination, or the coin waits |
| 7 | Seed proofs are heavy | Blocks that carry many of them | Eight a block on the current test values, or four Taproot proofs |
| 8 | Values still to be fixed | Everyone | Listed in section 8 |

## 1. The optional window is a rehearsal

From the optional height a factor that is present is checked in full, and a
malformed one makes the transaction invalid. A transaction with one factor is
as valid as before. An attacker with a cracked key spends with that key alone
until the mandatory height. Protection starts at the mandatory height.
(`src/consensus/qsave/verify.cpp`, the optional-window branch of
`CheckUniversalStructureAndCost`.)

One rule does start early: from the optional height a recovery output leaves
only by a release.

## 2. Script types with no factor yet

Every input is in scope after the mandatory height, whatever its script. The
two factors built here cover P2WPKH, P2PKH, P2SH-P2WPKH and the Taproot key
path, and plain `OP_CHECKMULTISIG` in P2WSH and legacy P2SH. An
input of any other type has no factor to show, so its only valid spend is the
redirection to recovery, and it leaves recovery through the pool. The coin is
held there for its owner.
(`src/consensus/qsave/verify.cpp`, "Universal in-scope selection";
`src/consensus/qsave/registered/bip322.cpp`, `ScriptMatchesFamily`;
`src/consensus/qsave/registered/multisig_factor.h`, "SCRIPT SHAPES COVERED".)

Pay-to-public-key, bare multisignature, P2SH-P2WSH, scripts with time locks
or hash locks, and witness versions this profile does not know are all in
this group. So is a Taproot output with a script tree as far as the seed
proof goes: the proof covers a BIP 86 output with no tree.
(`test/functional/feature_qsave_p2tr_spend.py`.) This reverses the earlier
document, which said bare multisignature stayed spendable with one factor for
ever.

## 3. A key the seed proof does not cover, with no registration

The seed proof shows that a key derives from a seed. It covers wallets whose
BIP32 seed is the 64-byte BIP39 seed, on the paths of BIP44, BIP49, BIP84 and
BIP86, with an account number below 65,536. Three groups fall outside it: a
key that was imported, a wallet whose BIP32 seed has another length, and a key
on another path. Bitcoin Core's descriptor wallet is in the second group,
because it seeds BIP32 with 32 bytes.

An owner in any of these groups registers the address before advance
registration ends, if its script type has the registered factor (limit 2).
After that the coin's route out of recovery is the pool: a keyholder group
signs a claim certificate on evidence, a delay runs, and a veto holder can
stop it. (`src/consensus/qsave/recovery/release.cpp`,
`src/consensus/qsave/seedproof/qd4_reconstruct.cpp`.)

## 4. A recovery output where the rule is ignored

The recovery script's owner branch is open to anyone under the old rules; the
soft fork is what restricts it. A node that has not adopted QSAVE, and any
chain before the optional height, lets anyone spend a recovery output. This
is the ordinary property of a soft fork. (`src/consensus/qsave/verify.cpp`,
the comment on template inputs.)

## 5. Transactions signed in advance

A transaction signed before switch-on with ordinary signatures alone spends
an in-scope coin with one factor, so it is refused after the mandatory height.
A Lightning commitment transaction of today is the common case. Two forms
stay valid: one for which every signer also gave a registered signature over
that exact transaction, and one that pays the recovery address, which either
partner can broadcast alone.
(`test/functional/feature_qsave_multisig_spend.py`, part two;
`test/functional/feature_qsave_lightning_recovery.py`.)

A pre-signed transfer to recovery depends on the profile it was signed
against: the registry, the pool's control structure and the fee caps are all
in the recovery address. A change to any of them is a different deployment.

## 6. The pool pays one destination

A release on evidence pays one destination and the reserve. Two claimants to
one recovery output, such as the two sides of a channel, need a destination
they both accept. Until they have one the coin stays in recovery.
(`src/consensus/qsave/recovery/release.h`, `CheckRecoveryGovernanceRelease`.)

## 7. Seed proofs are heavy

A seed proof took 31 to 37 seconds to make on a quiet 18-core machine (about
69 seconds for the Taproot key path), in a
test process that peaked at about 4.2 GB, and 15 to 22 milliseconds to verify.
The profile caps a block at eight. The verifier makes its cheap checks first,
so a malformed proof is refused before the expensive step. A Taproot proof is
charged twice the cost of the others, so a block takes four. A measurement on
a quiet machine is to confirm that figure.
(`src/consensus/qsave/seedproof/unified_stark_engine.cpp`,
`src/consensus/qsave/profile.h`, `SEED_LANE_PROOF_COST_P2TR`.)

The proof's security level is about 100 bits, proven, against a classical
forger. A forger with a quantum computer searching the proof's Fiat-Shamir
transcript has the generic figure of about 2^50 to 2^51 coherent evaluations,
and a quantum search for a seed whose key matches a 160-bit address hash needs
about 2^80 full derivations for one target. The seed-derivation draft explains
the cost of each. A measurement of more queries, toward about 200 bits against
a classical forger, is to follow.

## 8. Values still to be fixed

These are profile values, and a deployment fixes them.

- The pool's thresholds, delays, counts, rate limit and fees.
- The height at which advance registration ends and the per-block proof
  ceiling.

## Removed in December 2026

The earlier design's code is removed from the node, the consensus library
and the kernel library: the STK1 prover, verifier and adapter, the stand-in
verifier that accepted test proofs, and the placeholder verifiers of the
recovery routes. With them went the options `-qsavestarkverifier` and
`-qsavetestkeylane`, the RPCs `createqsavespend`, `createqsavetestkeyspend`,
`deriveqsavep2wsh` and `createqsaverelease`, the STK1 wallet commands, and
the profiles `regtest-stk1-v06` and `regtest-stk1-v07`. Those profile names
are unknown values and the node refuses to start with them.

Four profiles remain. A regtest node with no `-qsaveprofile` loads
`regtest-qsave-default-v01`. `regtest-qsave-lanes-v01` and the development
network's profile pin the same verifiers and need a registry.
`regtest-recovery-v01` is a test profile on the OP_RETURN carrier. The first
three pin the registered route's verifiers, the seed proof's and the pool's
SLH-DSA verifier, and one more: under the regtest default with no registry,
recovery route 1 is pinned to a verifier that refuses every release. No
profile loads on mainnet. `doc/qsave/qsave-pq-comparison.md` has the table.
(`src/consensus/qsave/profile.cpp`, `LoadQSAVEProfile`;
`src/consensus/qsave/registered/lane.h`, `LaneReleaseGuardVerifierId`.)
