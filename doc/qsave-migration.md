# QSAVE: what a coin holder does

QSAVE moves no coins. Every coin stays at the address it is at today, and the
soft fork adds a second factor to the spend. This document says what a holder
does before the rule switches on, what a spend looks like afterwards, and what
happens to a coin whose owner did nothing. It replaces the earlier runbook,
which described sweeping coins to new addresses (rotation). The `qsaverotate`
command is removed.

Each statement carries the file it was read from, so you can check it.

## The rule in one paragraph

A profile has two heights. From the **optional height** a spend may carry a
second factor, and a factor that is carried must be valid. From the
**mandatory height** every input of every transaction needs one of two things:
a valid second factor, or a transaction that sends the whole value to
**protective recovery**. A coin in recovery stays the owner's and leaves when
the owner shows a factor, or when the recovery pool releases it on evidence.
(`src/consensus/qsave/verify.cpp`, `CheckUniversalStructureAndCost`.)

Mainnet loads no profile in this release. The rule runs on regtest and on the
development network. (`test/functional/feature_qsave_mainnet.py`.)

## The two factors

| Factor | What you do before switch-on | What the spend carries | Script types built |
|---|---|---|---|
| Registered signature | Mine one registration record (68 or 80 bytes) for the address before advance registration ends under the registry | An SLH-DSA-SHA2-128s signature (7,856 bytes) over the exact transaction, with the record and its opening | P2WPKH, P2PKH, P2SH-P2WPKH, the Taproot key path; multisignature P2WSH and P2SH (see below) |
| Seed proof | Keep the wallet seed | A proof that the spending key derives from a seed the prover knows, bound to the exact transaction | P2WPKH, P2PKH, P2SH-P2WPKH, a BIP 86 Taproot output with no script tree |

The registered signature is the cheap route, and it needs the registration
mined in time.
(`src/consensus/qsave/registered/`, `test/functional/feature_qsave_registered_spend.py`.)

The seed proof serves the holder who registered nothing and still has the
seed. A proof took 36 seconds and about 4 GB of memory to make on an 18-core
machine, and a block takes eight of them at most on the current test values.
A Taproot proof takes about twice as long and about 8 GB, and a block takes
four of them.
(`src/consensus/qsave/seedproof/`, `test/functional/feature_qsave_seedproof_spend.py`,
`test/functional/feature_qsave_p2tr_spend.py`.)

`doc/qsave/qsave-pq-comparison.md` lists every script type with the factors
built for it.

Both factors cover the same per-input message. Under a profile whose carrier
is the paired proof transaction the message binds the spend's transaction ID, so a factor made for one transaction
is refused on every other. (`src/consensus/qsave/message.cpp`.)

### Multisignature coins

Each signer of an `m`-of-`n` `OP_CHECKMULTISIG` script registers a record of
their own before advance registration ends. A spend then carries one registered signature
from each signer whose ordinary signature it uses. For a legacy P2SH coin the
order of signing is fixed: add the carrier output, make the ordinary
signatures, then make the registered signatures over the signed transaction.
(`src/consensus/qsave/registered/multisig_factor.h`,
`test/functional/feature_qsave_multisig_spend.py`.)

## How a factor travels

The factor rides in a second transaction, the **proof transaction**, which
spends a zero-value carrier output that the spend adds as its last output.
The two are relayed and mined as a pair. (`src/consensus/qsave/pair.h`.)

## A spend with no factor

After the mandatory height a transaction with no factor has one valid form:
an entry record and the whole value, less a capped fee, paid to the recovery
output that the record names. Ordinary change is refused in that form. The
coin then sits in recovery under a script that commits to where it came from.
(`src/consensus/qsave/recovery/redirect.cpp`,
`test/functional/feature_qsave_recovery_entry.py`.)

A thief with a cracked key can therefore do one thing with it: send the coin
to recovery, where it waits for its owner.

A transaction signed before switch-on that already pays the recovery address
is valid afterwards as it stands. Two channel partners can pre-sign one for a
2-of-2 funding output and either can broadcast it alone later.
(`test/functional/feature_qsave_lightning_recovery.py`.)

## Leaving recovery

| Who | With what | State |
|---|---|---|
| The owner | A registered signature over the release transaction (route 1) | Built |
| The owner | A seed proof for the source script (route 2) | Built |
| The recovery pool | A claim certificate signed by a keyholder group, then a delay in which a veto holder can stop it | Built; thresholds and delays are profile data |

The owner's release pays any destination the owner signs for. Under the
regtest default, the lanes profile and the development network's profile a
veto lapses unless a second holder confirms it.
(`src/consensus/qsave/recovery/release.cpp`,
`test/functional/feature_qsave_release_factors.py`,
`test/functional/feature_qsave_pool_walk.py`.)

## What to do, by holder

- **You have the seed and advance registration is still open.** Register each address.
  Spends afterwards carry a signature.
- **You have the seed and advance registration has ended.** Spend with a seed proof.
- **Your coin is in a multisignature script.** Each signer registers before
  advance registration ends.
- **You hold a key with no seed behind it** (an imported key). Register the
  address before advance registration ends. After that, the coin goes to recovery on its
  first spend and leaves by the pool's release on evidence.
- **Your coin pays a public key directly** (P2PK, a 2009 coin). No factor is
  built for that script type. The coin goes to recovery on its first spend
  after the mandatory height and leaves by the pool's release on evidence.
- **You do nothing.** The coin stays where it is. Its first spend after the
  mandatory height sends it to recovery, and you release it with a seed proof
  or through the pool.

## Tools in this tree

The node checks the rule. The tools that make registrations, factors and
proofs here are test tools; they take seeds on the command line and are for
test seeds only.

| Tool | Use |
|---|---|
| `getqsaveinfo`, `getqsaverecoveryprofile`, `getqsaveanchor` | Read the profile, the recovery profile and a record's anchor |
| `createqsavefactorspend` | Add the carrier output, return the message each factor covers, and assemble the proof transaction's witness |
| `createqsaverecovery` | Build a redirection to recovery |
| `build/bin/test_qsave_factor` | Make a registration, a registered signature, a seed proof (test seeds) |
| `build/bin/qsave-keyholder` | Pool keyholder and multisignature signer commands (test seeds) |
| `contrib/qsave-devnet/` | Start a development network and make test transactions |

No RPC builds a release from recovery. The tests assemble one from a factor
made by `test_qsave_factor`.
(`test/functional/feature_qsave_release_factors.py`.)

### Removed in December 2026

The earlier STK1 test design bound a commitment into a new P2WSH address. It
is removed from the node and the wallet, with everything that served it:

- the RPCs `createqsavespend`, `createqsavetestkeyspend`, `deriveqsavep2wsh`
  and `createqsaverelease`;
- the options `-qsavestarkverifier` and `-qsavetestkeylane`;
- the profiles `regtest-stk1-v06` and `regtest-stk1-v07`, which are now
  unknown names and refused at startup;
- the wallet RPCs `getnewqsaveaddress`, `walletcreateqsaveproof`,
  `walletprocessqsavepsbt`, `qsavebackup`, `qsaverestore`,
  `qsaverecoverrecords`, `exportqsaverecords` and `importqsaverecords`.

### The wallet

`listqsavevulnerable` remains. It lists the wallet's unspent coins that have
no second factor registered. The node's wallet has no commands for
the registered signature or the seed proof. `contrib/qsave-wallet/` is a
separate test wallet that makes both, for test seeds.
