# QSAVE: the rule as built, by script type

December 2026. This document says, for each script type the node classifies,
which second factor is built in this tree and what a spend without one may
do. `doc/qsave-migration.md` says what a holder does, and
`doc/qsave/qsave-limitations.md` lists what the rule leaves open.

Each statement carries the file it was read from, so you can check it.

## History of this file

Until December 2026 this file was "QSAVE and the Post-Quantum Migration
Landscape". It described the STK1 design, in which a holder moved coins to a
new address that committed to a wallet secret, and six script classes could
no longer be spent after the mandatory height. That design is removed from
this tree. QSAVE moves no coins, and every coin has a valid spend after the
mandatory height. The file keeps its name so that links to it still resolve.

## What is not compared here, and why

The earlier text compared QSAVE with BIP 360, with a generic post-quantum
signature output type, and with commit-reveal and signature-sunset schemes.
Those sections are removed and nothing replaces them yet.

- The texts of those proposals are not in this repository. A comparison is
  written from the proposals' own texts, read in full, and the earlier
  sections cited none of them by revision.
- The QSAVE column of the earlier comparison described the removed design.
- The threat-model figures (qubit counts, gate counts, the share of supply
  with exposed keys) were quoted from outside papers that are not in this
  repository. They are removed with the sections that used them.
- The STK1 soundness and transport sections are removed with STK1. Their
  measured values were never filled in.

A comparison with other proposals is not written. When it is, it belongs in a
document of its own that names the revision of each text it read.

## The rule

A profile has an optional height and a mandatory height. From the optional
height a factor that a spend carries must be valid. From the mandatory height
every input in scope needs a valid second factor, or the transaction must be
a redirection that sends the whole value, less a capped fee, to protective
recovery. (`src/consensus/qsave/verify.cpp`,
`CheckUniversalStructureAndCost`.)

Every script class below is in scope except outputs that can never be spent.
(`src/consensus/qsave/verify.cpp`, `UniversalScopeScriptTypes`.)

## The second factors

| Factor | Proof system | What the node verifies | Size | Cost charged |
|---|---|---|---|---|
| Registered signature | 8, present when a registry is in force (`-qsaveregistry`, `-qsaveregistryhash`) | A registration record mined before advance registration ends under the registry, its opening, a BIP 322 source proof for the spent script, and an SLH-DSA-SHA2-128s signature over the per-input transaction message | Signature 7,856 bytes | The registry entry's `verify_cost` |
| Seed proof | 9 (P2WPKH), 10 (P2PKH), 11 (P2SH-P2WPKH), 12 (Taproot key path) | A proof that the key of the spent script derives from a seed the prover knows, bound to the per-input transaction message | At most 317,352 bytes with its prefix; 326,568 for Taproot | 50,000,000 units a proof, measured; 100,000,000 for Taproot, twice the others, to be confirmed by a measurement on a quiet machine |

(`src/consensus/qsave/registered/lane.h`,
`src/consensus/qsave/registered/spend_verifier.h`, `src/crypto/slhdsa.cpp`,
`src/consensus/qsave/profile.h`, `SEED_LANE_*`.)

A block's proofs are capped at 400,000,000 units under a profile with the
seed lanes. That is eight seed proofs of the first three kinds, or four
Taproot proofs. The cap is a profile value.
(`src/consensus/qsave/profile.h`, `SEED_LANE_MAX_BLOCK_COST`.)

The registered signature rests on SLH-DSA-SHA2-128s (FIPS 205), a hash-based
signature. The seed proof is a STARK with 30 queries and a blowup of 128; its
trace has 2^16 rows for the first three kinds and 2^17 for Taproot. Its
soundness bound is stated in
`src/consensus/qsave/seedproof/unified_stark_engine.h`.
(`src/consensus/qsave/seedproof/unified_seed_stark.h`.)

The ordinary signature of the script is still checked in every case. The
second factor is added to it.

## By script type

The classes are the values of `PrevoutScriptType`
(`src/consensus/qsave/bundle.h`).

| Class | Registered signature | Seed proof | Without a factor, after the mandatory height |
|---|---|---|---|
| P2PKH | Built (source family 0x00) | Built (path m/44', proof system 10) | Redirection to recovery |
| P2SH-P2WPKH | Built (0x01) | Built (m/49', proof system 11) | Redirection to recovery |
| P2WPKH | Built (0x02) | Built (m/84', proof system 9) | Redirection to recovery |
| P2TR | Built (0x03); the source proof at registration is a key-path signature. At the spend the registered factor authorizes the transaction and the node leaves the Taproot path free, so the key path and the script paths both spend | Built for a BIP 86 output with no script tree (m/86', proof system 12) | Redirection to recovery |
| P2WSH | Built for a plain `OP_CHECKMULTISIG` script: one signature from each signer whose ordinary signature is used, each signer holding one record from its own seed. Built for that script alone | Not built | Redirection to recovery |
| P2SH, legacy script | As P2WSH | Not built | Redirection to recovery |
| P2SH-P2WSH | Not built | Not built | Redirection to recovery |
| P2PK | Not built | Not built | Redirection to recovery |
| Bare multisignature | Not built: the authorization table admits no claim for the class | Not built | Redirection to recovery |
| Bare script | Not built | Not built | Redirection to recovery |
| Unknown standard, unknown non-standard (witness versions and scripts this node does not know) | Not built | Not built | Redirection to recovery |
| Provably unspendable | Out of scope | Out of scope | Nothing to spend |

(`src/consensus/qsave/registered/bip322.cpp`, `ScriptMatchesFamily` and
`VerifyBip322Full`; `src/consensus/qsave/registered/lane.cpp`,
`IsLaneMultisigType`; `src/consensus/qsave/registered/multisig_factor.h`,
"SCRIPT SHAPES COVERED"; `src/consensus/qsave/seedproof/statement.h`,
`SourceFamily`; `src/consensus/qsave/verify.cpp`,
`ValidateAuthModeForScriptType`; `test/functional/feature_qsave_p2tr_spend.py`.)

Notes on the table.

- A Taproot output with a script tree has no seed proof. The proof's
  statement covers the BIP 86 output key, and a proof for that key is refused
  on an output with a tree. (`test/functional/feature_qsave_p2tr_spend.py`.)
- P2PK has no factor. The authorization table admits no claim for it, and
  neither verifier accepts the script: the registered route takes the four
  source families above, and the seed proof takes the same four. The node
  reports it so: `getqsaveinfo` lists P2PK under `recovery_only_classes`, and
  `getqsaveutxostatus` and `listqsavevulnerable` give a P2PK output
  `factor_path` "none" and `recovery_only` true. Those answers are taken from
  what the verifiers take.
- A registration is one record for one address (68 or 80 bytes), or a batch
  record of 64 leaves. Records that supersede an earlier record are not
  built and never count as a factor.
  (`src/consensus/qsave/registered/spend_verifier.h`.)
- A factor that is carried and fails makes the transaction invalid. It does
  not turn the spend into a redirection.
  (`src/consensus/qsave/registered/lane.h`.)

## A spend without a factor

The one valid form is an entry record and the whole value, less a capped
fee, paid to the recovery output that the record names. The coin then sits
in recovery under a script that commits to where it came from. It stays its
owner's. (`src/consensus/qsave/recovery/redirect.cpp`.)

A coin leaves recovery in three ways.

| Route | With what | State |
|---|---|---|
| 1, the owner | A registered signature over the release transaction | Built. Needs a registry in force |
| 2, the owner | A seed proof for the source script | Built |
| The recovery pool | A claim certificate signed by a keyholder group, a delay, and a veto that lapses unless a second holder confirms it | Built; thresholds and delays are profile values |

Routes 1 and 2 check the same two factors as a direct spend, against the
script the coin came from, so a script type with no factor above has no
owner's route either. Such a coin leaves
recovery through the pool. (`src/consensus/qsave/recovery/release.cpp`,
`src/consensus/qsave/registered/lane.h`,
`src/consensus/qsave/recovery/routes/seed_release.h`.)

## Which profile loads where

| Chain | Profile | What it pins |
|---|---|---|
| Mainnet | None | No profile loads, under any name or argument |
| Testnet3, testnet4, the default signet | None | No profile is defined |
| Regtest, no `-qsaveprofile` | `regtest-qsave-default-v01` | The seed proof always; the registered signature when a registry is given; the paired proof transaction as carrier. It loads with no registry, and route 1 is then pinned to a verifier that refuses every release |
| Regtest | `regtest-qsave-lanes-v01` | The same. It refuses to load with no registry |
| Regtest | `regtest-recovery-v01` | A test profile on the OP_RETURN carrier, with the test switches. It needs a registry or the seed lane to have a proof system |
| A custom signet | `signet-qsave-devnet-v02` | The development network: both factors, the paired carrier, signalled activation. It refuses to load with no registry |

Under the regtest default, the lanes profile and the development network's
profile, a malformed factor in the optional window is invalid by consensus, the pool's veto is the confirmed veto,
and every registry entry is SLH-DSA-SHA2-128s.
(`src/consensus/qsave/profile.cpp`, `LoadQSAVEProfile`;
`src/node/qsave_args.cpp`; `src/kernel/chainparams.h`, `QSAVEDevnet`;
`test/functional/feature_qsave_mainnet.py`.)

## Not built

- A factor for P2PK, P2SH-P2WSH, bare scripts, Taproot script paths, and any
  P2WSH or P2SH script other than plain `OP_CHECKMULTISIG`.
- Records that supersede or succeed an earlier registration.
- Commands in the node's wallet for either factor. The STK1 wallet commands
  are removed. `listqsavevulnerable` remains and lists the wallet's unspent
  coins that have no second factor registered. `contrib/qsave-wallet/` is a
  separate test wallet that makes both factors, for test seeds.
- A profile for mainnet, testnet3, testnet4 or the default signet.
- A cost row for the Taproot seed proof that is measured on a quiet machine.
