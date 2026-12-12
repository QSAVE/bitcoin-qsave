# Known issues

Nothing in this repository runs on Bitcoin's main network. On mainnet, testnet3,
testnet4 and the default signet the QSAVE deployment is set to never active,
and the node refuses to start with any argument that would load a QSAVE
profile. The rules run on regtest and on a development network.

This commit has had three rounds of review by AI models and one outside
review, made on 11 and 12 December 2026 and checked against the code before
publication. `doc/qsave/AUDITS.md` summarises every round. An audit by an
outside firm is still to come.

This file lists what is known to be wrong or unfinished at this commit. Each
entry says what happens, how serious it is, and where the code is. Fee and
delay values quoted here are the test values in the profiles.

## Recovery

**A coin can enter recovery in a form that no release can name.** Critical;
the reach is narrow. A transfer to recovery is accepted when the executed path
of the spent input is longer than 100,000 bytes. Every release record and claim
certificate for that source is then refused as malformed, so the coin stays in
its recovery output. For an output of an unknown witness version anyone can do
this with no key, because the path is the whole witness. For a Taproot output
it takes a spend through a leaf above 100,000 bytes.
`src/consensus/qsave/recovery/source.cpp` (`BuildSourceDescriptor` and the
descriptor decoder), `recovery/redirect.cpp` (`CheckProtectiveRedirection`).

**The fee cap of a transfer to recovery grows with bytes the mover adds.**
High. The cap has a limb computed from the weight of the transaction as
presented. A mover who pads an input raises that limb up to the absolute cap.
In the test that shows it, an 80,000 sat coin enters recovery holding 1 sat.
A mover can also raise the cap of a coin that cannot be padded by adding a
heavy fee-only input of their own: in a second test a 45,000 sat coin enters
recovery holding 3,901 sat. A holder of a coin's classical key can burn as fee
the coin's value less 1 sat, up to the absolute cap of 100,000 sat for one
transaction. The fee goes to the miner. `recovery/redirect.cpp`.

**A transfer with fee-only inputs leaves the proof transaction's weight out of
its cap.** Medium. The cap of a transfer to recovery counts the weight of the
spend alone, while a release counts the spend and its proof transaction. A
transfer whose fee-only input carries an SLH-DSA signature can pay about
2.2 sat/vB for the pair. With a seed proof on the fee-only input the pair can
pay about 0.1 sat/vB, which is below the rate at which nodes relay.
`recovery/redirect.cpp`.

**The pool's completion can outbid the owner's take-back.** Medium. An owner
may take a coin back while a pool release is pending. The owner's release is
held to the fee cap by weight; the completion of the delayed pool release is
held to the absolute cap alone. In the last block of the delay the completion
can pay about 47 times the owner's best fee rate and replace it in the mempool.
`recovery/release.cpp`.

**The mover's mark can be replaced before the transfer confirms.** Medium; no
coin is at risk. The mark that names who moved a coin to recovery is covered by
the classical signature of the inputs and by nothing else. Anyone who can
re-sign the transfer, or anyone at all for a script that checks no signature,
can replace a relayed transfer with one that carries another mark. A claim can
be checked only while the recovery output is confirmed and unspent.
`recovery/record.cpp`, `getqsaverecoveryentry` in `src/rpc/qsave.cpp`,
`contrib/qsave-wallet/qsave-wallet`.

**A zero-value coin whose owner has no factor can be neither spent nor moved
to recovery.** Low. Each recovery output must hold at least 1 sat and may hold
at most the value of its input. `recovery/redirect.cpp`.

**A Taproot owner release by seed proof can carry no fee-only input.** High: a
consensus outcome that differs from the draft. The Taproot proof's cost row
equals the per-transaction ceiling, 100,000,000 units. A fee-only input adds its
own factor's cost, and a release record above 3,200 bytes adds one unit for each
byte, so either takes the release over the ceiling and it is refused with
`qsave-consensus-cost-exceeded`. A BIP86 coin in recovery worth less than the
release's fee, about 73,400 sat at 1 sat/vB, cannot leave by its owner's seed
proof, and its owner cannot release it to a P2WSH destination with a witness
script above about 3,100 bytes. The coin stays in recovery, and the pool route
and the registered route stay open to it. Raising the ceiling waits on the
one-proof rule for seed bundles. `profile.cpp`, `recovery/release.cpp`,
`verify.cpp`.

**A veto does not survive a reorganisation that mines the pending release at
another height.** Medium. The vetoed output commits the height at which the
pending output was mined. If a reorganisation mines the same release at another
height, the veto and any confirmation become invalid and must be signed again,
classical and Profile S, before the delay ends; otherwise the release
completes. `recovery/release.cpp` (`CheckPoolVeto`), `recovery/template.cpp`.

**A veto fee can take all that a single claimant was to receive.** Low. The
floor on the amount left after a veto covers destination lists and leaves a
single destination uncovered. In the test that shows it the completion pays the
claimant 0 sat and the block is accepted. `recovery/release.cpp`.

**The recovery fee caps are test values.** Medium. Every profile caps the fee
at 100,000 sat and at 2,000 sat for each 1,000 weight units. At those values a
release by seed proof is held near 1.44 sat/vB. `src/consensus/qsave/profile.cpp`.

**Every published profile uses test pool keyholders whose keys are public.**
High for any network of value. Every loadable profile, the development
network's included, uses the default pool control. Its keyholders' keys are
derived from strings printed in the source, and it sets no delay and no veto
holder. Anyone can sign a pool release on these profiles. `RegtestDefaultPoolControl` in
`src/consensus/qsave/profile.cpp`.

**A Lightning transfer signed in advance is guarded by the tools alone.**
Medium. The test-transaction tool and the test wallet set a lock time so that
the transfer cannot be mined before the optional height. Consensus leaves the
lock time unchecked, and the fee of a transfer signed in advance cannot be
raised later. `contrib/qsave-devnet/qsave_testtx.py`,
`contrib/qsave-wallet/qsave-wallet`.

**The profile loader accepts a rapid-recovery delay that would defeat the
owner's take-back.** Low. The owner's timelock counts from the creation of the
output it spends, the pending output included. A profile whose
`rapid_recovery_delay_blocks` is at or above a level's delay would block the
take-back. Every loadable profile sets 0. `recovery/release.cpp`,
`src/consensus/qsave/profile.cpp`.

**A stranger's coins can fill a pool's rate-limit window.** Low. A completion
recognises a pending-release output by its script. Where the pool control sets
a rate limit, anyone can pay their own coins to a script of the pending form,
complete it after the level's delay with no signature, and have that value
counted in the window. Genuine completions then wait for the window to clear.
The stranger's coins go to the destination their own script commits; pool
coins, payouts, vetoes and the owner's take-back are untouched. The default
pool control sets the rate limit to 0. `recovery/release.cpp`.

**Three kinds of witness-carried pool item have no size ceiling of their own.**
Low. The 200,000-byte limit applies to two kinds of record; pool authorisation,
removal and release-artifact items rely on the general transaction limits.
`recovery/record.cpp`.

**Witness versions 2 to 16 are under the rule.** High. After the mandatory
height the node refuses every ordinary spend of an output of witness version
2 to 16 and accepts a transfer of it to recovery from anyone. Bitcoin leaves
those versions spendable by anyone so that a later soft fork can give one of
them a meaning. A node running these rules would reject the blocks of such a
fork until the node is replaced, so the rule as built stands in the way of that
fork. The same outputs are the ones anyone can move into the unreleasable form
described in the first entry. `recovery/source.cpp`,
`src/consensus/qsave/verify.cpp`.

**A multisignature coin in recovery has no owner release.** Medium. The
release verifier of the registered route accepts one item with one source and
runs the single-key check. A registered multisignature coin that someone moves
into recovery can leave through the pool alone. `registered/lane.cpp`.

## Registered route

**A P2PKH output made from an uncompressed key has neither direct route.**
Medium. The source proof of the registered route requires a 33-byte key, and
the seed proof derives the compressed key. Such a coin is spent through
recovery. `registered/bip322.cpp`, `src/consensus/qsave/seedproof/statement.cpp`.

**The registry is an operator file.** High for any network of value. On a
profile that uses the registered route, the registry and its hash come from a
file the node operator supplies. Nothing compiled into the node pins it. The
height at which advance registration ends is declared in that file and has no
lower bound. The test wallet signs with an empty SLH-DSA context while the
verifier takes the context from the registry entry, which may be any string of
up to 255 bytes. `src/consensus/qsave/registered/registry.cpp`,
`src/node/qsave_registry.cpp`, `src/wallet/qsave/qd5_profile_s.cpp`.

**The address tag of a record is checked late.** Low. The tag is recomputed
where a record is used as a factor. A node cannot check it when the record is
mined, so the anchor index stores no tag. `registered/anchor_index.cpp`,
`registered/spend_verifier.cpp`.

**The multisignature signer walk runs front to back.** Low. The script
interpreter walks the keys back to front. The two orders can attribute a
signature to different keys, including two distinct keys chosen so that one
signature verifies under both. No one gains a route by it, because the signer
the code names must still supply their own Profile S signature.
`registered/multisig_factor.cpp`, `recovery/pool.cpp`.

**A registered bundle may mix registry entries.** High in a registry of several
entries; every published registry has one. The drafts say one registry entry
answers every claim of a transaction. The code picks the entry for each claim,
so one bundle can mix entries, and a node built from the drafts would refuse a
block that this node accepts. `registered/spend_verifier.cpp`,
`registered/registry.h`.

**Loading a registry on a pruned node needs a reindex.** Medium. The anchor
index is rebuilt from block 1 up to the advance registration end height. A
pruned node, or one missing any of those blocks, refuses to start with a
registry until it runs with `-reindex`. `src/validation.cpp`,
`registered/anchor_index.cpp`.

## Seed proof

**A seed-proof bundle can carry two proofs.** High: a consensus rule that differs
from the draft. The conditional-spending
draft says a bundle of a seed-derivation entry holds one claim, and that is the
rule. The code holds each proof to one claim but lets a bundle carry two, for
two inputs of the P2WPKH, P2PKH or P2SH-P2WPKH family: two such proofs cost
exactly the per-transaction ceiling, and the byte limit applies to each proof.
A node built from the draft would refuse a block that this node accepts. Relay
refuses such a pair once its proof payload passes 400,000 bytes, so the
difference shows in blocks alone. Found by reading the code; a test that shows
it is still to write.
`src/consensus/qsave/profile.cpp`, `src/consensus/qsave/verify.cpp`,
`src/consensus/qsave/carrier.cpp`.

**Verifier memory.** Medium. Eight seed proofs verified on eight threads hold
1,085,536 kB of transient memory. The draft's block measurement of 10 December
reports a lower peak for the whole node, 60 to 106 MB; the two are to be
measured again on one build. When a proof job ends with no verdict the
node runs it again and then stops; the block is not marked invalid and no peer is
penalised. An exception in the verifier is treated as a refusal.
`src/consensus/qsave/seedproof/`, `src/validation.cpp`.

**Staged verifiers and test provers are in two libraries.** Low. Four constraint
files that the verifier includes also hold earlier verifiers and six test-only
provers. Their symbols are in `libbitcoin_consensus.a` and `libbitcoinkernel.a`
and are absent from `bitcoind`. `src/consensus/qsave/seedproof/sha_air.cpp`,
`ripemd160_air.cpp`, `secp_air.cpp`, `ec_complete_air.cpp`.

**Activation and network identifiers are hashes of names.** Low. They commit
to a profile's name and leave out its heights and the genesis block.
`src/consensus/qsave/profile.cpp`.

**A registration hook for release routes is in consensus code.** Low. The node's
own start-up code uses it. `src/consensus/qsave/recovery/routes/route_iface.h`.

## Mempool and mining

**A child that pays for a paired spend is ranked without the proof
transaction's weight.** Medium. The mempool puts a pair's whole fee on the
proof transaction. A well-paying child of the spend forms a chunk with the
spend alone, and the block template takes spend, proof and child ahead of
transactions that pay more for each weight unit, so a miner loses fee income.
With `-checkmempool`, which is on by default on regtest alone, the same child
stops the node on an assertion. No consensus fault. `src/txmempool.cpp`
(`RankQsavePair`, `check`), `src/node/miner.cpp`.

**Someone who holds another key of the same script can keep a valid pair out of
relay.** High where vetoes or multisignature spends must relay. A failure found
after pairing is recorded against the proof transaction's wtxid, which then
enters the recent-rejects filter. Re-signing the spend with another valid key
keeps its txid, passes the script check and fails the QSAVE check; paired with
the honest proof transaction it keeps that transaction out of relay until the
next block, and the holder can repeat it each block. A miner that receives the
pair directly still mines it. `src/validation.cpp` (`PackageQSAVEChecks`),
`src/node/txdownloadman_impl.cpp`.

**A pair is held to the maximum fee rate on the spend alone.** Medium.
`submitpackage` and `testmempoolaccept` check `maxfeerate` against the spend,
which carries the whole pair's fee on a small size. A seed-proof pair above
about 19 to 23 sat/vB, or a registered pair above about 630, is refused unless
`maxfeerate` is 0, which the test wallet passes. `src/rpc/mempool.cpp`,
`src/validation.cpp`.

**A full mempool evicts a pair with the child that paid for it.** Medium. The
proof transaction is evicted as a chunk of its own at the pair's rate, and its
spend and any child that paid to bump the pair go with it. A child cannot raise
a pair's eviction rank. `src/txmempool.cpp`.

**A second seed-proof spend of unconfirmed change is refused.** Medium. Two
seed-proof pairs cannot share a cluster, so spending the change of a pending
seed-proof spend with another seed proof is refused as `too-large-cluster` until
the first confirms. `src/txmempool.cpp`, cluster limits.

**A restart drops some transactions that depend on a pair.** Medium. A
transaction that spends an output of a paired spend, and a pair whose fee comes
from a fee delta on its proof transaction, are dropped when the node reloads
its mempool. `src/node/mempool_persist.cpp`.

**A node with `-datacarrier=0` relays no paired spend.** Medium. The proof
transaction's `OP_RETURN` is refused before the QSAVE carrier rules run, and
`-qsavecarrier=1` does not change that. `src/policy/policy.cpp`.

**Refusing an all-zero proof costs about as much as verifying an honest one.**
Medium. An all-zero proof passes every check before the final composition check
and was refused in 31.5 to 33.3 ms, against 14.8 to 21.4 ms for an honest proof.
The node refuses it while holding its main lock, and the sending peer is not
penalised, as upstream penalises no peer for an invalid transaction.
`src/consensus/qsave/seedproof/unified_stark_engine.cpp`, `src/validation.cpp`.

**The mempool is re-checked in full on every tip change.** Low; a cost. The
walk includes one SLH-DSA verification for each entry on the registered route.
`RevalidateMempoolForQSAVE` in `src/validation.cpp`.

## RPC and node wallet

**`signrawtransactionwithwallet` returns a complete spend that the node
refuses.** Medium. The send and PSBT RPCs run the completion gate first.
`finalizepsbt` with `extract=false` and `send` with `add_to_wallet=false`
return a finalized PSBT. The GUI's commit path runs without the gate.
`src/wallet/rpc/spend.cpp`, `src/rpc/rawtransaction.cpp`.

**PSBT completion checks a pair by its shape.** Medium. It reports success
before the factor is verified. The RPC help states the limit. `src/psbt.cpp`,
`src/wallet/rpc/spend.cpp`.

**The status RPCs answer by script class.** Medium. `getqsaveutxostatus` and
`listqsavevulnerable` report `factor_path` `single_key` for a P2PKH output with
an uncompressed key and for a Taproot output with a script tree, neither of
which has that route. They report a pay-to-anchor output as going to recovery
alone, while consensus lets it be spent with no factor and refuses it as an
input of a transfer to recovery. `src/rpc/qsave.cpp`,
`src/wallet/qsave/enumerate.cpp`.

**The signet miner cannot sign blocks after the mandatory height.** Medium on a
development network with a keyed challenge. `walletprocesspsbt` refuses the
BIP325 block-signing PSBT that `contrib/signet/miner` builds. `src/wallet/`,
`src/rpc/`.

**`createqsaverecovery` stops the node on a malformed txid.** Low. A txid that
is not 32 bytes trips an assertion. The RPC runs on regtest alone and needs an
authenticated caller. `src/rpc/qsave_recovery.cpp`.

## Build and continuous integration

**The code has been built and tested on macOS on Apple silicon alone.** Medium
for anyone building elsewhere. Bitcoin Core's own CI, run once on this commit,
failed on every other platform and in lint before any test ran. The causes
found: `QSAVEProductionProfile` declared as `class` in one header and `struct`
in others, an unneeded `default:` and three unused functions, each an error
under `-Werror`; enumerators named `OPAQUE` and `OPTIONAL`, which clash with
Windows macros; unguarded `__int128`; a link dependency from the consensus
library up to the common library; missing includes; and twelve lint checks,
among them circular includes and include guards. GitHub Actions is turned off
for this repository until these are fixed.

## Further findings

The outside review of 11 and 12 December 2026 also found Low and Note items in
the RPCs, the test wallet, the contributed tools and vector files, the
cryptographic code and the drafts. Each is listed with its status in `doc/qsave/AUDITS.md`.

## Test wallet

**The test wallet signs a message the node supplies.** Medium. For a registered
spend `contrib/qsave-wallet/qsave-wallet` signs the authorization message that
its RPC endpoint returns. The release path computes its message locally. An
endpoint that lies can obtain a second factor for another transaction.

**A refused transfer to recovery stays prepared.** Low. The test wallet keeps a
transfer that the node refused and sends it again unchanged on the next run.
`contrib/qsave-wallet/qsave-wallet`.

## Tests still to run

A build with the wallet off and a build on Linux are still to run. The four
long seed-proof suites passed on a binary of this code on 11 December 2026:
`qsave_ckd_air_tests` (33 cases), `qsave_leaf_binding_tests` (5),
`qsave_seedproof_dishonest_tests` (50) and `qsave_unified_seed_stark_tests`
(12).
