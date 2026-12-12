# Audits of this code

Every review of this code is summarised here, with what became of its findings.
Open defects are listed in `KNOWN_ISSUES.md`. No review so far is by an outside
security firm; that audit is still to come.

## The rounds

| Round | Date | Reviewers | Commit | Findings |
|---|---|---|---|---|
| 1 | 9 December 2026 | Four AI models, under one brief | `38bb67b4fd` on the development branch, before this release copy | 56 after merging: Critical 3, High 18, Medium 29, Low 6. 21 were fixed before the release copy was made; the rest were found not to be node defects, were closed in the drafts, or are carried into `KNOWN_ISSUES.md` |
| 2 | 10 and 11 December 2026 | Two AI models, with an independent check of each finding | The release commit | 22: Critical 2, High 3, Medium 8, Low 9. Those that are open are in `KNOWN_ISSUES.md` |
| 3 | 11 and 12 December 2026 | Two AI models, on cryptography and gaps | `d1f3c4e02a` | No way found to forge an SLH-DSA signature or a seed proof, to learn a seed from a proof, or to replay a signed message in another role. 16 findings, Medium 4, Low 11, Note 1, mostly about what the drafts state; the drafts were corrected for the bytes each key signs, the adversary of each security figure and the wallets the seed proof covers |
| Outside review | 11 and 12 December 2026 | Will Reid, by his account with three independent scanners and a referee | `d1f3c4e02a` | 128 items, each checked against the code before publication. See below |

The AI rounds were run by the project. Their reviewers read the code and ran
tests against it; every serious finding was re-run by a separate checker.

## The outside review

Each item was checked against the code at this commit, by reading it and, where
it could be shown, by a test on a regression-test node. The verdicts:
confirmed with a different reach or mechanism 52, confirmed 48, already known 24, refuted 3, not confirmed 1.
Of the items confirmed, by the severity assigned on checking:
High 3, Medium 9, Low 57, Note 31.
No newly confirmed item lets anyone take a coin. The three confirmed High items
are a relay block that needs a second key of the same script; a registered
bundle that may mix registry entries, which the drafts forbid; and a Taproot
owner release by seed proof that can carry no fee-only input, which the drafts
allow. All three are in `KNOWN_ISSUES.md`. The review's checkpoint on the seed
proof and its cryptography found no forgery and no missing constraint, in
agreement with round 3. Severities here may differ from the reviewer's own.

Part is the section of the review: Headline for its summary findings, 1 for
RPCs, PSBT, start-up and wallets, 2 for tools, vectors, build and CI, 3 for
consensus framing and costs, 4 for recovery, the pool and the registry, 5 for
the seed proof, the STARK engine, SLH-DSA and HKDF.

| Part | Item | Finding | Verdict | Severity | Status |
|---|---|---|---|---|---|
| Headline | C-1 | All-zero proof costs full verify time under `cs_main`, with no peer penalty | Already known | Medium | Already listed |
| Headline | C-2 | A self-made PENDING output fills the pool's rate-limit window | Already known | Low | Already listed |
| Headline | C-3 | Exceptions mapped to block invalidity; bad_alloc behaviour | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| Headline | C-4 (1) | Bundle byte limit applied per proof; a bundle can carry two proofs | Already known | High | Already listed |
| Headline | C-4 (2) | Mixed coin types cannot be spent in one transaction ("lockout") | Refuted | — | Not upheld |
| Headline | C-5.1 | A pair is refused by the default `maxfeerate` | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| Headline | C-5.2 | CPFP child is not credited to the proof tx; `-checkmempool` assertion; eviction takes the  | Already known | Medium | Already listed |
| Headline | C-5.3 | Spending unconfirmed seed-proof change hits the cluster limit | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| Headline | C-5.4 | TRUC (v3) cannot carry a pair | Already known | Note | Already listed |
| Headline | C-5.5 | No package relay; double download; orphanage reservation | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| Headline | C-5.6 | Full mempool re-check on every tip change | Already known | Low | Already listed |
| Headline | C-6.1 | Unauthenticated 68-byte OP_RETURN records bloat the anchor index | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| Headline | C-6.2 | No start height: loading a registry on a pruned node needs -reindex | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| Headline | C-7.1 | `unsigned __int128` in `DrawFp` breaks MSVC | Already known | Low | Already listed |
| Headline | C-7.2 | Staged verifiers and test provers in the consensus and kernel libraries | Already known | Low | Already listed |
| Headline | C-7.3 | Empty SLH-DSA context in wallet signing; deterministic SLH-DSA | Already known | Low | Already listed |
| Headline | 1B-1 | Witness v2-v16 captured | Already known | High | Already listed |
| Headline | 1B-2 | >100,000-byte executed path bricks a coin in recovery | Already known | Critical | Already listed |
| Headline | 1B-3 | Padding raises the recovery fee cap (fee burn) | Already known | Critical | Already listed |
| Headline | 1B-4 | Multisig signer walk order; no owner release for registered multisig | Already known | Medium | Already listed |
| Headline | 1B-5 | Long STARK suites and Linux / wallet-off builds not run | Already known | Low | Already listed |
| 1 | CP1-1 | `createqsaverecovery`: assert on a short txid, txid read in internal order, unchecked vout | Confirmed | Low | Confirmed; open |
| 1 | CP1-2 | `verifyqsavebundle` says valid for a factorless spend of a missing or mempool output; hold | Confirmed | Low | Confirmed; open |
| 1 | CP1-3 | A child of a paired spend, and a zero-fee pair carried by a fee delta on its proof, are lo | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| 1 | CP1-4 | Negative `prioritisetransaction` on a pair: `-checkmempool` assertion with no child; pair  | Confirmed | Low | Confirmed; open |
| 1 | CP1-5 | `-qsave=off` refuses to start with the registry or lanes profile still set, or with an anc | Confirmed | Low | Confirmed; open |
| 1 | CP1-6 | PSBT completion passes no chain context, so registered spends on the OP_RETURN carrier and | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-7 | `submitpackage` and `testmempoolaccept` apply `maxfeerate` to the spend alone | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| 1 | CP1-8 | Function-local static profile cache | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 1 | CP1-9 | DNS and fixed seeds are stamped without the QSAVE bit, so `-qsavepeerrequire=1` never dial | Confirmed | Low | Confirmed; open |
| 1 | CP1-10 | Peer profile omits part of the rule set; it is sent after VERACK | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-11 | `-privatebroadcast` with peers that require QSAVE | Confirmed | Low | Confirmed; open |
| 1 | CP1-12 | `-datacarrier=0` refuses every proof transaction; the bundle ceiling exceeds standard weig | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| 1 | CP1-13 | Encrypting the wallet leaves plaintext `qsavesecret` records | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-14 | The node wallet refuses a 0-sat carrier output; `bumpfee` of a pair | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-15 | Test wallet accepts negative and hardened address indices | Confirmed | Low | Confirmed; open |
| 1 | CP1-16 | Spare registered change addresses used up by refused and change-less sends | Already known | Low | Already listed |
| 1 | CP1-17 | to-recovery of small coins; `redirect_many` first-satoshi check; register fee probe | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-M1 | `-qsavemandatoryheight=never` or `-noqsavemandatoryheight` read as 0 | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-M2 | `-qsave*` options lack NETWORK_ONLY | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 1 | CP1-M3 | `descriptorprocesspsbt` has no `proof_tx`; the gate throws with `finalize=false` | Confirmed | Low | Confirmed; open |
| 1 | CP1-M4 | `PairsStructurally`: wrong reason logged; records on a non-recovery spend; no canonical pa | Already known | Note | Already listed |
| 1 | CP1-M5 | `getqsaveinfo` prints the same ids in two byte orders | Confirmed | Note | Confirmed; open |
| 1 | CP1-M6 | `policy_accepts_qsave_spend`, `getdeploymentinfo`, `getblocktemplate` misreport | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-M7 | `estimateqsavepair` allows over 100 inputs; `standard` ignores cost | Confirmed | Low | Confirmed; open |
| 1 | CP1-M8 | Proof cache: exception safety, domain, process-wide | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 1 | CP1-M9 | `qsaveprofile` handler: version, flags, trailing bytes, duplicates, sender's service bit | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-M10 | Proof-transaction txid malleation; per-peer orphan budget | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-M11 | A gate refusal leaves coins locked and uses a change index | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-M12 | `listqsavevulnerable` lists dead unconfirmed outputs and hides coins of evicted spends | Confirmed | Low | Confirmed; open |
| 1 | CP1-M13 | Test wallet: negative `--fee`, NaN/Infinity fee rate, release pre-checks, probe overestima | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-M14 | Test wallet: mover-verify, uppercase txid, tracebacks, bech32, large mempool, state.json,  | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 1 | CP1-L1 | LoadMempool counters | Confirmed | Note | Confirmed; open |
| 1 | CP1-L2 | Anchor-table rebuild cannot be interrupted | Confirmed | Note | Confirmed; open |
| 1 | CP1-L3 | No `memory_cleanse` on `Registration` and `SignerKey` | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 1 | CP1-L4 | RPC and option help errors | Confirmed | Note | Confirmed; open |
| 2 | CP2-1 | `bitcoin_consensus` needs symbols of `bitcoin_common`; GNU ld fails | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 2 | CP2-2 | `__int128` and POSIX headers break 32-bit and Windows builds | Already known | Low | Already listed |
| 2 | CP2-3 | Wallet-off build: test tools not built; functional tests crash | Confirmed | Low | Confirmed; open |
| 2 | CP2-4 | `measure_readiness.py` blind to the paired carrier; leaves bare multisig out | Confirmed | Low | Confirmed; open |
| 2 | CP2-5 | `walletprocesspsbt` refuses the signet block-signing PSBT at the mandatory height | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| 2 | CP2-6 | Missing direct includes, IWYU failures, `-Wunique-object-duplication` | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 2 | CP2-7 | `qd4_indexer.py`: framing differs from consensus, partial-rescan fork stranding, no `recor | Confirmed | Low | Confirmed; open |
| 2 | CP2-8 | Stale recovery fixtures compiled into `test_bitcoin` and used by no test | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 2 | CP2-9 | `zero_proof_refusal.cpp` does not compile | Confirmed | Note | Confirmed; open |
| 2 | CP2-10 | Vector tools fail on Python 3.9, LibreSSL, `--help` | Confirmed | Note | Confirmed; open |
| 2 | CP2-11 | Bitcoin Core lint checks fail; long STARK suites in the default `ctest` | Confirmed | Low | Confirmed; open |
| 2 | CP2-M1 | `qsave_testtx.py`: no lock on redirect, fee, factor-skeleton carrier, `status` vs `status_ | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 2 | CP2-M2 | Indexer: unbounded `/records`, 400 instead of 503, IPv6 and percent-encoded credentials | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 2 | CP2-M3 | `gen_profile_pins.py`: devnet `network_id`, no bare default mode, multisig class, `optiona | Confirmed | Note | Confirmed; open |
| 2 | CP2-M4 | Dead STK1 TraceHash in a consensus header; stale `statement.h` comments | Confirmed | Note | Confirmed; open |
| 2 | CP2-M5 | contrib shell scripts: `set -e`, macOS-only commands, Clang-only flags | Confirmed | Note | Confirmed; open |
| 2 | CP2-M6 | Signing code in the kernel; ACVP loop bound; stale comments | Confirmed | Note | Confirmed; open |
| 3 | CP3-1 | A bundle with no claims is accepted at zero cost; third-party proof swap | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 3 | CP3-2 | Two seed proofs in one bundle: valid in blocks, forbidden by the draft | Already known | High | Already listed |
| 3 | CP3-3 | Optional window: stray non-entry recovery records on ordinary spends | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 3 | CP3-4 | POST_QUANTUM_NATIVE inputs: zero cost, no cost_table_id check, verifier never called | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 3 | CP3-5 | Witness of a paired spend not bound (annex, script path, same-txid pinning) | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 3 | CP3-6 | Release digest leaves out the spend txid; inline route_artifact under the pair | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 3 | CP3-7 | Unchecked int64 cost sums; Route-1 flat 2,000 | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 3 | CP3-BIP1 | RPC and test vectors put different values in the claim's index fields | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 3 | CP3-BIP2 | Profile hashes leave things out | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 3 | CP3-BIP3 | Registered spend with about 50 to 100 inputs: valid in blocks, refused by relay | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 3 | CP3-BIP4 | Pay-to-anchor CPFP as 1P2C; ephemeral dust | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 3 | CP3-BIP5 | Draft says registered coins are protected from the optional height | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| 3 | CP3-BIP6 | Gaps in the drafts (six sub-items) | Confirmed, with a different reach or mechanism | High | Listed in KNOWN_ISSUES.md |
| 3 | CP3-M1 | Mempool re-check returns early when the deployment goes inactive | Confirmed | Low | Confirmed; open |
| 3 | CP3-M2 | Package path lacks the relay-only downgrade | Confirmed | Note | Confirmed; open |
| 3 | CP3-M3 | Invalid ChunkRole accepted; unchecked uint16 cast | Refuted | — | Not upheld |
| 3 | CP3-M4 | Recovery template classified without the script-hash check | Not confirmed | — | Not upheld |
| 3 | CP3-M5 | Proof transaction ignores the peer's fee filter | Confirmed | Low | Confirmed; open |
| 3 | CP3-M6 | Taproot script-policy seam, dead bare-script arms, fields not cleared | Already known | Note | Already listed |
| 4 | CP4-1 | Same-block removals read the pre-block removal table | Confirmed | Low | Confirmed; open |
| 4 | CP4-2 | A veto commits the pending output's mined height; a reorg that moves the release invalidat | Confirmed | Medium | Listed in KNOWN_ISSUES.md |
| 4 | CP4-3 | Pair failure is blamed on the proof transaction's wtxid; an altered spend censors the hone | Confirmed | High | Listed in KNOWN_ISSUES.md |
| 4 | CP4-4 | The cutoff-to-enforcement gap is not applied to spends in the optional window | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 4 | CP4-5 | Rate limit does not count the delayed release's fee or veto fees | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 4 | CP4-6 | Signer walk front to back; one signature can verify under two distinct keys | Already known | Low | Already listed |
| 4 | CP4-BIP1 | Template state field order | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 4 | CP4-BIP2 | "The spender does not state it" vs POOL_AUTH labels; walk order | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 4 | CP4-BIP3 | Zero reserve: 0-sat RESERVE output at delay 0, none at completion | Confirmed | Low | Confirmed; open |
| 4 | CP4-BIP4 | Magic-collision guard unreachable | Confirmed | Note | Confirmed; open |
| 4 | CP4-BIP5 | Multisignature cost: count × registry maximum vs draft's sum of entries | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 4 | CP4-BIP6 | Entry reject-reason table incomplete | Confirmed | Low | Confirmed; open |
| 4 | CP4-BIP7 | Undocumented preimages and layouts; stale comments | Already known | Low | Already listed |
| 4 | CP4-BIP8 | Watermarks draft lacks commitment_id, script matching, registry header fields, batch path  | Confirmed | Low | Confirmed; open |
| 4 | CP4-M1 | Veto/completion cost flat in the number of inputs; O(n²) precompute; 32 × fee | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 4 | CP4-M2 | 0-sat RESERVE output at delay 0; evidence class 0 forces 0 fee | Confirmed | Low | Confirmed; open |
| 4 | CP4-M3 | Destination shape admits OP_RETURN witness scripts and P2SH-wrapped templates | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 4 | CP4-M4 | Proof transaction malleable by a clone record differing in bytes 48..63 | Confirmed | Low | Confirmed; open |
| 4 | CP4-M5 | Pending anchor and pool-state maps outside -dbcache accounting | Confirmed | Low | Confirmed; open |
| 4 | CP4-M6 | Profile and decoder validation gaps | Confirmed | Low | Confirmed; open |
| 4 | CP4-M7 | Pool fuzz harness asserts the wrong predicate; stale PSBT error variable | Confirmed | Note | Confirmed; open |
| 4 | CP4-M8 | 65-byte keys admitted in P2WSH multisignature | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 5 | CP5-1 | A Taproot owner release by seed proof costs the whole per-transaction ceiling: no fee-only | Confirmed | High | Listed in KNOWN_ISSUES.md |
| 5 | CP5-2 | Output buffers written before aliased inputs are read (SLH-DSA key generation and signing, | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 5 | CP5-3 | The seed-proof release verifier does not check the source's base type or executed path | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 5 | CP5-BIP1 | The seed-release binding is hashed twice; the drafts state it once | Refuted | — | Not upheld |
| 5 | CP5-BIP2 | The wire format, transcript header, preamble and Poseidon instance are not fully stated in | Confirmed, with a different reach or mechanism | Low | Confirmed; open |
| 5 | CP5-BIP3 | The seed-proof verifier accepts a QD4 header whose locator revision is not zero | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 5 | CP5-BIP4 | Taproot soundness figures disagree (102.45 / 101.85) and the deriving script is absent | Already known | Low | Already listed |
| 5 | CP5-BIP5 | 64-byte seed scope, 33-byte SEC1 wording, `spent_amount` | Already known | Note | Already listed |
| 5 | CP5-M1 | Secret witness tables, stack limbs and HMAC pads are freed without a wipe | Already known | Low | Already listed |
| 5 | CP5-M2 | `memcpy(rkey, nullptr, 0)` for an empty HMAC key or HKDF salt | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 5 | CP5-M3 | `DeriveBip32Path` wraps an index of 2^31 or more; `VerifyStatementNative` accepts seeds of | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 5 | CP5-M4 | `MerkleTree::Root()` on an empty tree; `EvaluateOnCoset` drops high coefficients | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 5 | CP5-M5 | `ValidateUnifiedProofEnvelope` refuses Taproot proofs above 317,332 bytes; the tools' veri | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
| 5 | CP5-M6 | Hardening bundle (MoneyRange before cast, header size, secp context, degenerate challenges | Confirmed, with a different reach or mechanism | Note | Confirmed; open |
