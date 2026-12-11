# QSAVE activation: design note

December 2026.

This note describes how the QSAVE rule is switched on. The code in this tree
is built to the recommendation in section 3. Every value left open is one
value in the chain parameters, and section 9 lists them.

Claim labels: `[read]` read in a file, `[ran]` run and the output seen,
`[derived]` follows from things read or run.

## 1. The footing

- The route is an emergency release. After an audit by an outside firm the
  software is published, mining pools are asked to run it, and the rule holds
  once pools with a majority of the hash power enforce it. That audit is still
  to come.
- Pools need a common switch-on height, so that none enforces before the
  majority does.
- The fork ships the base rule, protective recovery and the seed-derivation
  factor together. No coin is burned, no coin is frozen, there is no
  deadline for an owner.
- No break of secp256k1 has been published. The design assumes that keys can
  already be cracked.
- No height, date, threshold or pool is given. Each one is a parameter below.

## 2. What exists today `[read]`

- The two stage heights are fields of the chain parameters
  (`Consensus::Params::qsave_optional_spend_height`,
  `qsave_mandatory_height`). Under the `FLAG_HEIGHT` mode every gate compares
  a block height with them (`src/validation.cpp`, `ResolveQSAVEDeployment`):
  the rule starts at a height fixed in the release whether or not any miner
  runs the release.
- A version-bits deployment `DEPLOYMENT_QSAVE` exists (bit 27). It is set to
  never start on mainnet, testnet3, testnet4 and the default signet. The
  `SIGNALLED` mode reads it (section 3).
- The heights are part of the deployment profile and the profile hash commits
  to them (`src/consensus/qsave/deployment.cpp`). Recovery records carry
  that hash. So the heights of a profile cannot be discovered after the fact
  from signalling: they have to be fixed when the profile is published.
- A malformed factor in the optional window is invalid by consensus under
  the regtest default, the lanes profile and the development network's
  profile. So both heights change block validity, and both need the common
  switch-on, not only the enforcement height.
- Before the optional height a recovery record has no consensus meaning
  (`src/consensus/qsave/verify.cpp`, the comment on template inputs). The
  recovery output's owner branch is a bare `OP_1`
  (`src/consensus/qsave/recovery/template.h`). So a recovery output on a
  chain where the rule is not in force can be spent by anyone. This matters
  in section 6.

## 3. Recommendation: signalled lock-in at fixed heights, and failure if the majority is not there

One sentence: the release fixes the two heights; miners running the release
signal; if a majority threshold of one whole signalling period signals early
enough, the rule starts at exactly the published heights; if not, this release
never starts the rule on that chain.

### 3.1 Mechanism

| Element | Design | Value |
|---|---|---|
| Signalling | Version bits, BIP 9 state machine as Bitcoin Core already implements it. A node running the release sets the bit in the blocks it builds itself while the deployment is started or locked in (`VersionBitsCache::ComputeBlockVersion`). The rule `qsave` is optional for `getblocktemplate` clients, so a template served to pool software that does not name the rule keeps the bit (section 7). | Bit 27 `[read]`. Parameter. |
| Signalling period | A fixed number of blocks. States change only on a period boundary. | Parameter. Mainnet's difficulty period is 2016 blocks and Core's deployments use it `[read]`. |
| Threshold | Lock-in needs at least `threshold` signalling blocks inside one period. Startup refuses a threshold that is not more than half the period, because the rule needs a majority. | **Parameter. Not given. See 5.3 for what it trades.** |
| Start | Signalling counts from the first period boundary whose median time is at or after `start`. | Parameter. |
| Lock-in | The period after the one that met the threshold is locked in. Nothing is enforced during it. It is the notice period for nodes and wallets. | One period. |
| Minimum activation height | Equal to the profile's `optional_height`. Startup refuses a profile where they differ, or where `optional_height` is not a period boundary. | The profile's `optional_height`. Parameter. |
| Switch-on | Decided once per chain, at the block of height `optional_height`. If the deployment is active for that block (so lock-in happened at least one whole period earlier), the optional rules apply from `optional_height` and the mandatory rules from `enforcement_height`. | Both heights are profile fields. Parameters. |
| Enforcement delay | `enforcement_height − optional_height`. | Parameter. |
| Timeout | There is no clock timeout. The decision block is the timeout: a chain that has not locked in one whole period before `optional_height` has failed. | `optional_height − period`. |
| Failure | The rule never starts on that chain under this profile, even if the bit is signalled later. A new release with new heights is a new profile with a new hash. | Recommended default. Switchable, see 4. |
| Reorganization | The stage of a block is a function of that block's own ancestors and height. Nothing is stored. See 3.2. | — |

The gate, for the block that follows `prev` at height `h` `[derived]`:

```
if no profile is loaded:                 nothing applies
if mode is FLAG_HEIGHT:                  locked = true
if mode is SIGNALLED:
    if h < optional_height:              nothing applies
    anchor = ancestor of prev at height optional_height − 1
    locked = (version-bits state for the block after anchor is ACTIVE)
optional  = locked and h >= optional_height
mandatory = optional and h >= enforcement_height
```

### 3.2 Reorganizations

- The state is recomputed from headers every time, with Core's existing
  per-period cache keyed by block index. There is no "activated" flag on disk
  to roll back.
- A reorganization that does not reach below `optional_height − period`
  cannot change the outcome. One that does replaces the signalling blocks
  themselves, and each branch is then judged by its own blocks. Two branches
  can disagree only if they differ in the signalling periods.
- When the tip moves, the mempool is revalidated for the next block
  (`Chainstate::RevalidateMempoolForQSAVE`). A transaction
  that was valid before the boundary and is not valid after it leaves the
  mempool when the tip reaches the boundary. If the tip is rolled back below
  the boundary the node accepts that transaction again when it is resubmitted;
  the node does not keep it.
- Tests in this tree (`test/functional/feature_qsave_activation.py`):
  revalidation at both boundaries, `invalidateblock` and `reconsiderblock`
  across both, a reorganization from a chain that locked in to a longer chain
  that did not, the return by `invalidateblock`, and a restart on each chain.

### 3.3 Snapshots (AssumeUTXO)

A snapshot holds the set of unspent outputs and nothing else. The stage of a
block can be computed on a snapshot chain, because headers are synchronized
before a snapshot loads. The registered route's anchor index is not in a
snapshot, so a snapshot is refused on a QSAVE chain until it is.
Registrations are made before advance registration ends, so the
missing data is from before activation as well as after.

Built: `loadtxoutset` is refused whenever a QSAVE profile is loaded, with the
RPC error `QSAVE: snapshots are refused while a QSAVE profile is loaded`, and
a node refuses to start with a QSAVE profile over a snapshot chainstate that
has not finished background validation. The refusal can be removed when the
anchor index is carried in the snapshot format.

### 3.4 Mainnet

Nothing in this tree can turn the rule on for mainnet. The mainnet chain
parameters keep the deployment at never-start and both heights at the
never-active value, and no profile loads on mainnet under any name. A node
on mainnet refuses to start if it is given any argument that selects a
profile, a height, a carrier, a lane or the activation mode (`-qsaveprofile`,
`-qsaveoptionalheight`, `-qsavemandatoryheight`, `-qsaveactivation`,
`-qsavecarrierkind`, `-qsavepairplacement`, `-qsaveoptionalmode`,
`-qsaveseedlane`; `-qsaveregistry` and `-qsaveregistryhash` are refused by
the registry loader), and refuses `-qsave=on` and `-qsave=required` because
no profile loads. `-qsavetestdoubles` is refused on every chain. The
arguments that selected a verifier no longer exist. Unit tests
(`qsave_mainnet_tests`) and a functional test
(`test/functional/feature_qsave_mainnet.py`) hold this.
Turning the rule on for mainnet needs a code change to the chain parameters,
the profile loader and the argument check, in a later release.

## 4. The alternatives, and the switch

`Consensus::Params::qsave_activation_mode` is the switch. Two values are
built.

| Option | What it is | For | Against |
|---|---|---|---|
| **A. `SIGNALLED`** (recommended; built; default on the test network) | Section 3. | The rule starts only where a majority of blocks came from the release. Every enforcing node starts at the same height. Upgraded nodes are never led onto a minority chain by their own rule. | Miners holding more than `period − threshold` of a period's blocks can stop it. Signalling shows what software produced a block, and a pool can run the release and later stop. |
| **B. `FLAG_HEIGHT`** (built; regtest default) | The rule starts at the published heights unconditionally. | Nobody can veto. Simplest to state. | If a majority of hash power is not enforcing at the height, upgraded nodes reject the most-work chain and split from the network at once (section 6). It does not meet "none enforces before the majority does". |
| C. Signalled, with a flag height if signalling fails | A, then B at a later height. | Removes the veto while giving pools the first chance. | Has B's split risk at the later height. Needs a second pair of heights in the profile, and so a change to the profile encoding. **Not built.** |
| D. Heights discovered from signalling | The rule starts a fixed number of blocks after lock-in, whenever that is. | No published dates. | The profile hash commits to the heights and recovery records carry the hash `[read]`, so the profile could not be published in advance. **Not built.** |

## 5. What each party sees

### 5.1 A node that has upgraded

`getqsaveinfo` reports the mode, the activation status (undecided, activated
or failed), the two heights and whether each stage applies to the next block.
`getdeploymentinfo` reports the version-bits state and the signalling count
for the current period. At the boundary the mempool drops
what the next block may not contain.

### 5.2 A node that has not upgraded

- It accepts every block the enforcing miners produce. The rule only removes
  transactions that were valid before, so this is a soft fork `[derived]`.
- It also accepts blocks that break the rule. After enforcement, an ordinary
  spend with no second factor is still a standard transaction to that node
  and to a miner that has not upgraded `[derived]`. So, unlike SegWit or
  Taproot, a miner that has not upgraded does not need to be attacked to
  produce an invalid block: it will include ordinary payments and every such
  block is invalid to the enforcing majority.
- So a node that has not upgraded keeps following short branches that the
  majority then overtakes. Its confirmations are unreliable in proportion to
  the hash power that is not enforcing.
- Its own ordinary payments stop confirming on the majority chain. Nothing is
  taken from it; its payments wait until its wallet is upgraded or it sends a
  redirection.
- Bitcoin Core warns when an unknown version bit locks in and activates
  (`VersionBitsCache::CheckUnknownActivations`) `[read]`. Operators of old
  nodes get that warning during the lock-in period.

A model of the third point `[ran]`. Assumptions: a share `q` of hash power
does not enforce and every block it finds contains an ordinary spend; no
propagation delay. The script that produced the table is outside this tree.
Reorganizations seen by a node that has not upgraded, per 1,000 blocks:

| Not enforcing | Reorganizations | 2 deep or more | 3 or more | 6 or more | Deepest in 2,000,000 blocks |
|---|---|---|---|---|---|
| 5% | 45 | 4.3 | 0.5 | 0.002 | 7 |
| 10% | 80 | 15 | 3.5 | 0.08 | 9 |
| 25% | 125 | 55 | 28 | 5.8 | 38 |
| 40% | 80 | 51 | 37 | 20 | 188 |
| 45% | 45 | 32 | 25 | 15 | 625 |
| 49% | 10 | 7.5 | 6.1 | 4.3 | 7,132 |

This is a model and not a measurement of the Bitcoin network.

### 5.3 What the threshold trades

The rule needs a majority. A bare majority is enough for the enforcing chain
to win in the end. The table shows what the minority costs meanwhile: at 45%
not enforcing, a node that has not upgraded sees a six-block reorganization
about fifteen times in a thousand blocks, and six confirmations mean nothing
to it. At 5% it sees one in about half a million blocks. A higher threshold
gives exchanges and merchants that have not upgraded a usable chain; a lower
one makes the rule harder for a minority of miners to block. No value is
chosen here. The test network uses test values only (section 8).

## 6. The risk of a chain split if exchanges do not follow

Two cases.

**The majority of hash power enforces (the only case option A allows at
switch-on).** There is one chain in the long run. An exchange that has not
upgraded stays on it. What the exchange suffers is in 5.2: deposits it
credits from a block that is later reorganized away, and withdrawals that do
not confirm because they carry no second factor. The first is a
double-spend exposure for the exchange, in proportion to the hash power not
enforcing. The second is a loss of service, not of coins. There is no second
coin.

**The majority stops enforcing, or never did (option B at its height, option
C at its later height, or pools that signalled and then went back).** The
most-work chain then contains blocks the rule rejects. Upgraded nodes stay on
the shorter enforcing chain. Nodes that have not upgraded stay on the longer
one. That is a lasting split with two ledgers. If exchanges are on the longer
one, the market treats that one as Bitcoin, and the protection exists only on
the other.

On the longer chain the rule is not in force, so a recovery output there is
spendable by anyone (section 2). A redirection is valid on both chains, and
could be replayed on the chain without the rule. A wallet that redirects
during a split therefore risks the coins on the chain that does not enforce.
This is a reason to prefer A, and it gives two requirements for wallets and
tools. The test tool in this tree meets the first, and prints the node's
activation status when it refuses:

1. Never build a redirection unless the node reports the mandatory stage
   active for the next block.
2. During the lock-in period and after, show the user the activation state
   from the node, not from a date.

Option A cannot prevent pools from going back after switch-on. Nothing in
consensus can. What limits it is that the pools chose to run the release, and
that going back orphans their own blocks while the majority stays.

## 7. Items for pool operators, found while reading the code

- `getblocktemplate` treats `qsave` as an optional rule for the client
  (`src/deploymentinfo.cpp`, `gbt_optional_rule = true`;
  `src/rpc/mining.cpp`) `[read]`. While signalling is open, a template
  served to pool software that does not list `qsave` keeps the bit, so a pool
  signals by running the release. Once the deployment is active the same
  request is still served. The template contains valid transactions alone
  either way.
- A pool that adds its own transactions to a template after switch-on must
  hold them to the rule, or its block is invalid.

## 8. The test network

A custom signet with the QSAVE profile `signet-qsave-devnet-v02`, in
signalled mode. (The first profile, `signet-qsave-devnet-v01`, is withdrawn
and refused at startup.) The values are test values chosen to cross both boundaries
in minutes: period 20 blocks, threshold 16, optional height 60, mandatory
height 120. None is a proposal for mainnet. They are in
`src/kernel/chainparams.h` (`QSAVEDevnet`) and `src/kernel/chainparams.cpp`.
The profile is refused on the default signet and on every other chain. How
to run it on one machine, and what a public network, a faucet and an explorer
still need, is in `contrib/qsave-devnet/README.md`.

## 9. The choices and their state

1. **Mode.** A (signalled, fail if no majority), B (flag height) or C
   (signalled, then flag height). Built to A. B is one value. C is not
   built.
2. **Threshold and period** for mainnet. Not chosen.
3. **Heights**: `optional_height`, `enforcement_height`, signalling start.
   Not chosen.
4. **On failure**, A implies a second release with new heights.
5. **`getblocktemplate` rule**: optional for pool software, so running the
   release is enough to signal and to keep mining (section 7).
6. **Snapshots**: refused on a QSAVE chain until the registered route's
   anchor index is in the snapshot format.
7. **The optional height as a consensus boundary.** A malformed factor in the
   optional window is invalid by consensus, which is what sections 2 and 3
   assume. Under a profile that enforced the optional stage by relay policy
   alone, `enforcement_height` would be the one consensus boundary and the
   decision block could move to it. The mechanism is unchanged.
8. **A recovery output where the rule is not in force** is spendable by
   anyone, because its owner branch is a bare `OP_1` and the soft fork is
   what restricts it. Under A this covers every chain that did not lock in.
   `doc/qsave/qsave-limitations.md` records it as limit 4.

## 10. Proposed text for the conditional-spending draft (as a diff)

The conditional-spending draft (`doc/qsave/bips/`), section "Activation":

```diff
-Before that deployment is proposed, its specification MUST fix the signalling method, threshold, signalling period, lock-in rule, minimum activation height, enforcement delay, timeout or failure behavior, and activation-state handling during reorganizations. The versionbits parameters, readiness measurements, cost limits and reference hardware benchmarks are '''TBD'''.
+The deployment uses version-bits signalling with the state machine of BIP 9. The deployment profile fixes <code>optional_height</code> and <code>enforcement_height</code>; the activation parameters fix the bit, the signalling period, the threshold and the start. The minimum activation height equals <code>optional_height</code>, which MUST be a multiple of the signalling period. The threshold MUST be more than half the period.
+
+A chain has activated the profile if and only if the version-bits state of its block at height <code>optional_height</code> is ACTIVE, which requires lock-in at least one full period earlier. On such a chain the Optional stage applies from <code>optional_height</code> and the Enforced stage from <code>enforcement_height</code>. On any other chain neither stage ever applies under this profile, whatever is signalled later. There is no separate timeout.
+
+The stage of a block is a function of its height and its ancestors only. Nodes MUST NOT store an activation flag. After a reorganization each block is judged by its own ancestors, and the mempool is revalidated for the next block.
+
+The values of the bit, period, threshold, start and both heights are '''TBD'''. Readiness measurements, cost limits and reference hardware benchmarks are '''TBD'''.
```
