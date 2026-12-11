# qsave-wallet

A command-line TEST wallet for the QSAVE soft fork. It is test code: built
with the tests, for test networks, with its seed stored in clear.

QSAVE adds a second factor to every spend. This wallet makes the two factors
the tree has verifiers for:

- the registered route: an SLH-DSA key, derived from the seed and registered
  on chain for one address; a spend carries an SLH-DSA signature over the
  exact transaction. The parameter set and the profile byte are those of the
  node's registry;
- the seed proof: a zk-STARK that the seed which derives the address also
  derives a committed value, for P2WPKH (BIP84), P2PKH (BIP44), P2SH-P2WPKH
  (BIP49) and the Taproot key path (BIP86).

The factor travels in a paired proof transaction directly after the spend. A
coin with no factor can only go, whole, to the profile's protective-recovery
output; its owner releases it from there with a factor. Every coin stays
where it is until a command spends it.

## What it refuses

- A node whose chain is `main`, and any chain it does not know. The check is
  made on every command, before anything else is asked of the node.
- A destination address with a mainnet prefix (`bc1`, `1`, `3`), before any
  connection is made.
- An RPC endpoint that is not `127.0.0.1`, `localhost` or `::1`.
- A seed file, a mnemonic file or an RPC URL file that group or others can
  read.
- A mnemonic or an RPC password given as an argument. An argument shows in
  the process list and in the shell's history.
- Paying for a registration from an address whose public key is still
  private, unless the coin or the address is named (see `register`).
- `qsave-wallet-tool` refuses QD4 network id 0 (mainnet) on every command.

`test/functional/tool_qsave_wallet_mainnet.py` runs these refusals.

## Parts

| Part | What it is |
|---|---|
| `contrib/qsave-wallet/qsave-wallet` | The wallet. Python 3, standard library and this repository's `test/functional` modules. |
| `contrib/qsave-wallet/bip39-english.txt` | The BIP39 English word list (sha256 `2f5eed53…3b24dbda`, checked at each use). |
| `build/bin/qsave-wallet-tool` | The second factor: the SLH-DSA registration and signature, and the seed-proof prover. C++, `src/test/qsave_wallet_tool.cpp`: the code of `test_qsave_factor` with the seed read from a file. |

Build the tool target only:

    cmake --build build --target qsave-wallet-tool

The second factor is made by the tool alone. The ordinary signature, the
transaction encodings, the redirection to recovery and the release message
come from `test_framework/qsave_factor.py`,
`contrib/qsave-devnet/qsave_testtx.py` and
`test/functional/feature_qsave_recovery_release.py`, which it imports. BIP39
(word list, checksum, PBKDF2) is done with `hashlib`.

## What the wallet asks the node

| RPC | For |
|---|---|
| `getblockchaininfo` | The chain, on every command. |
| `getqsaveinfo` | The profile, the stages in force, the carrier, the proof systems, the recovery template and fee limits. |
| `getqsaveregistry` | The registry in force: the entry the wallet registers under (authority profile byte, SLH-DSA parameter set, authorization context, signature length), the record formats it admits, the QD4 network id and the height at which advance registration ends. |
| `getqsaveanchor <record>` | Whether a record is structurally valid and whether it is anchored. |
| `estimateqsavepair` | The size of a spend with its proof transaction, counted before the factor exists. The fee is a rate times this size. |
| `getqsaverecoveryentry <txid> <n>` | A recovery output as the node rebuilds it from the chain: witness script, nonce, source descriptor. |
| `createqsavefactorspend` | The carrier output and the message each factor signs. |
| `scantxoutset`, `getrawmempool`, `gettxout`, `getmempoolinfo` | The wallet's coins and the node's minimum fee rate. |
| `submitpackage`, `sendrawtransaction` | Sending. |

The wallet signs a transaction the node returns only when it is the wallet's
own transaction with the profile's carrier output added. The message a factor
signs is computed by the node; the wallet takes it as given.

## What is stored, and where

Everything is in the wallet directory (`--wallet-dir`, default
`~/.qsave-test-wallet`, mode 0700):

| File | Mode | Holds |
|---|---|---|
| `mnemonic.txt` | 0600 | The BIP39 mnemonic, in clear. |
| `seed.hex` | 0600 | The 64-byte BIP39 seed (empty passphrase), in clear. `qsave-wallet-tool` reads this file. |
| `state.json` | 0600 | The chain the directory was first used on; the next address index of each type; derived scripts; for each address asked about, its registration (record, commitment, blind, BIP322 source proof, SLH-DSA public key) and its seed-proof statement; the addresses the wallet has spent from; the registered change addresses still unused; for each coin sent to recovery, what its release needs. |

The seed is in clear. The Python standard library offers hashing and key
derivation and leaves ciphers to other packages, and a wallet should use a
reviewed cipher. Anyone who can read the directory has the coins. Use it for
test coins only.

`state.json` is written to a second file, flushed, and renamed into place. A
redirection to recovery is written there before the node sees the
transaction.

The tool derives the SLH-DSA secret key from the seed each time it signs, and
the key stays in the tool's memory. The seed reaches the tool by file name.
The tool opens the seed file once, reads its mode from the open descriptor,
and wipes the seed and the secret key before it returns. The Python process
holds the seed in ordinary memory while it derives the ordinary signing keys.

## Connecting

The password comes from the environment, from a file or from the node's
cookie:

    QSAVE_WALLET_RPCURL=http://user:password@127.0.0.1:18443 qsave-wallet <command>
    qsave-wallet --rpcurl-file <file, mode 0600> <command>
    qsave-wallet --cookie-file <datadir>/regtest/.cookie --rpcport 18443 <command>

`--rpcurl` takes a URL with no password. Other options: `--wallet-dir`,
`--tool <path>` (or `QSAVE_WALLET_TOOL`), `--rpctimeout <seconds>`,
`--gap <n>` (addresses scanned beyond the last one handed out, default 5).
Every command prints one JSON object. A refusal prints `error: ...` on
standard error and exits 1. A `note: ...` line on standard error reports what
a reconciliation found.

## Fees

The factor binds the spend's txid, so the fee is fixed before the factor is
made. Every command that sends takes `--fee-rate <sat/vB>` or `--fee <sat>`.
With neither, the rate is the node's minimum (the larger of its relay minimum
and its mempool minimum; 0.1 sat/vB on a default regtest node).

- `send`: the rate times `estimateqsavepair`'s `pair_vsize` for the route and
  the coin's type, plus the bytes by which an output exceeds a P2WPKH output.
  The estimate is an upper bound. For the registered route it is within 5
  virtual bytes of the pairs measured (2,477 counted, 2,474 real, for
  P2WPKH). For a seed proof it counts the proof at the size cap of its
  family: 79,772 virtual bytes counted for a P2WPKH pair of 68,356, which is
  17 per cent more.
- `release`: the rate times the size of the same release with a placeholder
  of the factor's length, limited by the recovery fee cap.
- `to-recovery` and a registration before the mandatory height: the rate
  times the size of a first signed copy, limited for `to-recovery` by the
  recovery fee cap.

## Commands

`init [--words 24|12] [--mnemonic-file FILE|-] [--show-mnemonic]`
: A new BIP39 mnemonic from the operating system's entropy
  (`secrets.token_bytes`) and nothing else: 24 words, 256 bits, by default;
  `--words 12` gives 128 bits. `--mnemonic-file` imports a mnemonic (English,
  checksum checked) from a file of mode 0600, or from standard input with
  `-`. An imported 12-word mnemonic keeps its 128 bits; the output states the
  entropy. Refuses to overwrite a wallet.

`status`
: From the node: chain, height, profile name, activation mode and status, the
  optional and mandatory heights and whether each is in force, whether a coin
  may go to recovery now, the carrier, the proof systems, the deployment and
  recovery profile identifiers, the recovery fee limits, the registry's hash,
  network id, entries and the height at which advance registration ends, the
  entry this wallet registers under, and
  the default fee rate.

`address --type p2wpkh|p2pkh|p2sh-p2wpkh|p2tr [--index N]`
: The address at `m/purpose'/1'/0'/0/N` (purpose 84, 44, 49, 86; coin type 1
  on every test network). Without `--index`, the next one.

`balance`
: Confirmed, unconfirmed and in-recovery totals, in satoshis.

`list`
: Each coin: outpoint, type, path, address, amount, confirmations, whether
  the address's public key is public already, and its second factor:
  `registered` (the address's record is in the node's anchor index),
  `seed-proof capable` (the profile has the seed lane of that type), or
  `recovery only`. Recovery outputs are listed apart, each with who made it.
  Confirmed coins come from `scantxoutset`; unconfirmed ones from the mempool.

`register [--type T --index N] [--fund-from TXID:VOUT] [--allow-expose ADDRESS] [--change-addresses N] [--change-type T]`
: Makes the SLH-DSA key of each address from the seed, under the registry's
  entry (`getqsaveregistry`), and sends one transaction with one `OP_RETURN`
  record per address: a single QD4 record of 68 bytes (format 0x41) with the
  BIP322 source proof. Without `--type`, every address that holds a coin and
  is unregistered. A registry that admits no such record is refused with a
  message that lists what it admits.

  The paying coin's ordinary signature reveals the public key of its address,
  for every coin at that address. The payer is therefore the coin named with
  `--fund-from`, or else the largest confirmed coin at an address whose key
  is public already: a Taproot address (the key is in the script), an address
  this wallet has spent from, or an address named with `--allow-expose`. With
  no such coin the command sends nothing and lists the addresses that hold
  coins. The output names the address a payment exposes. The wallet knows its
  own spends; a spend made by other software from the same seed is unknown to
  it.

  The change goes to a new address, which the same transaction registers.
  The transaction also registers `--change-addresses` unused change addresses
  (default 3, type P2WPKH) for the change of later registered spends. A
  record counts only if it is mined before advance registration ends under the
  registry (`cutoff_height` and `cutoff_inclusive` in `getqsaveregistry`):
  after that the command refuses and sends nothing.

`send --to ADDR --amount BTC [--route registered|seedproof] [--coin TXID:VOUT]`
: Spends one coin. Builds the spend, has the factor made for that exact
  signed transaction, builds the paired proof transaction and submits the two
  with `submitpackage`. Without `--route`: the registered route if the coin's
  address is registered, otherwise the seed proof. Prints the time the factor
  took, the prover's own time, the sizes of the factor, the proof and the
  proof transaction, the size the fee was counted on, and where the change
  went. If no coin that covers the amount has a factor, nothing is sent and
  the message says so.

  The change of a registered spend goes to a registered address: an unused
  change address that `register` registered, of the coin's type first. With
  none left while advance registration is open, it goes to a new change
  address and the output says to run `register` before the height at which it
  ends. With none left after advance registration ends, it returns to the
  address the coin was at, which is registered. The
  change of a seed-proof spend goes to a new change address of the coin's
  type, which has the same seed lane. The output states the address, its path
  and its second factor each time.

`send ... --force-no-factor`
: A test flag. Sends the ordinary signature alone. From the mandatory height
  the node refuses it and the wallet prints the node's reason.

`to-recovery --coin TXID:VOUT`
: The factorless transfer of the whole coin (less the fee, which the recovery
  rule caps) to the profile's protective-recovery output, with its entry
  record. The wallet sends it when the node enforces the release rule for the
  next block: from the mandatory height, and from the optional height on a
  profile that enforces the optional stage by consensus. Before the optional
  height, and in the optional stage of a profile that enforces it by relay
  only, the wallet refuses and gives the reason: a block could then spend the
  recovery output with no release record.

  The transaction has one input and one recovery output. That is the form
  the node accepts for one coin: the output holds the coin's value less the
  fee.

  The transaction carries a lock time: one less than the first height at
  which the node requires a release record of a spend of a recovery output
  (the optional height, or the mandatory height on a profile that enforces
  the optional stage by relay only), with the sequence number `0xfffffffe`
  that makes it effective. No block below that height can include the
  transfer, on any node, upgraded or not. The output prints it as
  `lock_time`. This is a wallet rule and not a consensus rule. It does not
  help on a chain where activation fails, because there a recovery output is
  never protected. A wallet that signs a transfer ahead of time and holds it,
  as two Lightning channel partners do, therefore signs it once the
  deployment is locked in and not before, and partners exchange transfers
  only after lock-in (`presigned_lock` in
  `contrib/qsave-devnet/qsave_testtx.py`;
  `test/functional/feature_qsave_lightning_recovery.py`).

  The entry is written to `state.json` before the transaction is submitted.
  If the node's reply is lost, the next command asks the node whether it has
  the transaction and prints a note. If the node has no trace of it, running
  `to-recovery` for the same coin sends the same transaction again.

`to-recovery --coins TXID:VOUT,TXID:VOUT,...`
: Sends two or more coins of ONE address to recovery in one transaction.
  Input 1 pays recovery output 1, input 2 pays recovery output 2, and so on
  in the order given. Each recovery output has its own script, which names
  its one source coin, and holds that coin's value less an equal share of
  the fee. The recovery rule caps each coin's share at the transaction's fee
  cap divided by the number of coins; a `--fee` above that is refused and the
  wallet prints the cap.

  The coins must be at the same address. The node
  refuses a transfer whose coins are at different addresses, and the wallet
  refuses before it sends. Coins at several addresses go in one transfer for
  each address.

  Each recovery output is released on its own with `release`, by the route
  its source address has. The output lists every recovery outpoint beside
  the coin it came from. `state.json` holds one entry for each, written
  before the transaction is submitted, and the same command with the same
  coins sends the same transaction again after a lost reply.

`to-recovery ... --asset-coin TXID:VOUT` and `to-recovery ... --assume-assets`
: For a coin that may carry an inscription or Runes.
  The wallet cannot see either; it acts on what it is told. `--asset-coin`
  names one coin and may be given more than once; `--assume-assets` treats
  every coin that way.

  Such a coin goes to recovery alone, with `--coin`. `--coins` refuses a
  transfer that holds one and sends nothing. The reason is how both kinds of
  asset follow satoshis and outputs, which no QSAVE rule changes:

  - **Inscriptions** follow single satoshis, and satoshis go from the inputs
    to the outputs first in, first out. In a transfer of one coin the
    recovery output is the first output and holds the first satoshis of the
    coin, in their order; the record's outputs hold nothing; the fee is the
    last satoshis of the coin. An inscription therefore stays in the recovery
    output, at the same offset, unless it sits on one of the last satoshis:
    with a coin of 10,000 satoshis and a fee of 300, satoshis 0 to 9,699 are
    kept and 9,700 to 9,999 pay the fee. The command prints both ranges. In a
    transfer of several coins each coin's fee share is taken from the front
    of the next coin's range, so an inscription near the start of the second
    coin can land in the first owner's output, and one near the end of the
    last coin in the fee.
  - **Runes** in a transaction with no runestone all go to the first output
    that is not `OP_RETURN`. A transfer to recovery has no runestone (its
    record's outputs are `OP_RETURN` followed by one data push, which is not
    a runestone). In a transfer of one coin that output is the coin's own
    recovery output. In a transfer of several coins it is the first coin's,
    which would receive the Runes of every coin.

  Two consensus rules stand behind this. Every coin of one transfer is at one address, so the output that
  receives the Runes of a transfer of several coins is the same owner's. And
  the fees paid by the coins in front of a coin are smaller than that coin's
  own recovery output, so the FIRST satoshi of every coin lands in its own
  recovery output and no recovery output is empty. An inscription on a
  coin's first satoshi is therefore safe whoever makes the transfer. One at
  another offset can still be moved by the fees in front of it, which is why
  the wallet keeps a flagged coin alone.

  **A mover** (someone who moves another person's coin to recovery, `--mover-key`)
  must do the same: move a coin that may carry an asset alone, as the one
  input of its transfer, and never beside other coins. The mover cannot tell
  from the coin alone; a small output (330 or 546 satoshis) at a Taproot
  address is the usual sign, and `--assume-assets` is the safe setting.

  **The same care is needed at release.** A release does not change these
  rules either:

  - An owner release of one output (`release`) pays the destination as its
    first output and the fee from the last satoshis. An inscription and any
    Runes go to the destination. Release such an output on its own. A
    release may take inputs that pay only the fee (after the
    recovery input, each with its own second factor), so that the
    destination receives the recovery output whole; this wallet has no
    command for that yet.
  - A pool release pays the destination first and the reserve second. At a
    level with a delay the first output is the pending output, which holds
    everything; the transaction that completes it pays the destination
    first, then the reserve. The first satoshi, and with it an inscription at
    the start of the coin, goes to the destination. All Runes go to the
    destination. The reserve receives the satoshis after the destination's
    and no Runes, so the reserve does not hold back any part of an asset.
  - A pool release to several claimants pays them in the order the
    keyholders list them. The first-listed claimant receives the first
    satoshis and all Runes. The keyholders list first the claimant who is to
    receive the asset. The fee of a veto that lapses comes from the
    last-listed claimant, which is the end of the range.

`to-recovery ... --mover-key` and `to-recovery ... --mover-pubkey-file FILE`
: Records who made the transfer. The entry record carries a 32-byte nonce
  that the mover chooses. With one of these options the wallet sets it to a
  tag of the mover's quantum-safe key:

      tag = SHA256("QSAVE/v1/mover" || 0x03 || public key || 32 random bytes)

  The public key is an SLH-DSA-SHA2-128s key of 32 bytes. `--mover-key` uses
  the wallet's own mover key, which it derives from the seed at a path that
  holds no coins (`mover-key` prints it). `--mover-pubkey-file` takes the key
  of someone else, such as a recovery operator, as 64 hex characters in a
  file. The random bytes are new for every transfer, so two transfers by one
  mover show unrelated tags until the mover claims them. The wallet keeps the
  random bytes in `state.json` and prints them once.

  The transfer's ordinary signature covers the entry record, because the
  record is in the transaction's outputs. The transfer pays the mover
  nothing, and the fee caps are the same with a tag as without one. A
  transfer made with neither option reports `no mover tag`.

  A transfer of several coins (`--coins`) has one entry record and so one
  tag. Every recovery output of that transaction carries it, and a claim
  names the output it is for.

`mover-claim --coin TXID:VOUT [--payee HEX] [--random HEX]`
: Prints the claim as JSON: the recovery output, the network id, the public
  key, the random bytes, a 32-byte payee field and the mover key's SLH-DSA
  signature. The signature covers the network id, the transaction id, the
  output index and the payee. The payee field is free for the party that
  pays movers to define; it defaults to zeros. `--random` supplies the random
  bytes when another wallet made the transfer for this wallet's key.

`mover-verify --claim-file FILE`
: Checks a claim against the chain through the node. It reads the entry
  with `getqsaverecoveryentry`, computes the tag from the claim's public key
  and random bytes, compares it with the entry's nonce, and verifies the
  signature. It prints `valid` with the amount and confirmations, or the
  reason for a refusal. It uses any wallet directory and reads no seed. The
  node describes a recovery output while that output is unspent, so a claim
  is checked before the owner releases the coin.

`release --coin TXID:VOUT --to ADDR [--dest-witness-script HEX] [--route registered|seedproof]`
: The owner's release of a recovery output whose source coin was at an
  address of this wallet. For an output this wallet sent to recovery,
  `state.json` has what the release needs and the node's
  `getqsaverecoveryentry` must agree with it. For an output made by other
  software, the wallet builds the release from `getqsaverecoveryentry` alone;
  the output must be confirmed and the source address must be within the
  scan range (`--gap`). A recovery output has one source coin, whether its
  transaction sent one coin to recovery or several. Route 1 is the SLH-DSA signature
  of the key registered for the source address; route 2 is a seed proof for
  the source address, bound to the release. The release signs the exact
  transaction.

  The destination is a P2PKH, P2SH, P2WPKH or P2TR address, or a P2WSH
  address given with its witness script (`--dest-witness-script`), which the
  release record discloses as the rule requires. A P2WSH destination with no
  script, or with a script of another hash, is refused before a factor is
  made.

## Still to build

- Passphrase encryption of the seed, and a BIP39 passphrase.
- More than one input in a `send`. `send` spends exactly one coin; an
  amount larger than every single coin is refused. (`to-recovery --coins`
  takes several.)
- Batch records (QD4 format 0x42) and checkable records (0x43). `register`
  makes single records (0x41) only.
- The OP_RETURN carrier. `send` and `release` need a profile whose carrier is
  the paired proof transaction; on any other they refuse.
- Release of a recovery output whose redirection is still unconfirmed and
  was made by other software.
- A check of the message the node asks a factor to sign. The wallet checks
  the transaction; it takes the message from the node.
- A view of the chain's history. The wallet learns that an address's key is
  public from its own spends and from the Taproot type; an imported seed
  with earlier spends needs `--allow-expose` or `--fund-from`.
- Taproot outputs with a script tree, multisignature, P2WSH and P2PK as
  wallet addresses. The wallet derives the four single-key types only.
- Accounts other than 0.
- A coin history. `list` asks the node each time, so a reorganisation shows
  only as a changed answer.

## Tests

    test/functional/tool_qsave_wallet.py                    # end to end, two profiles
    test/functional/tool_qsave_wallet.py --skip-taproot     # one seed proof (P2WPKH)
    test/functional/tool_qsave_wallet.py --recovery-proof   # adds a P2PKH coin to recovery and its release by seed proof
    test/functional/tool_qsave_wallet.py --more-proofs      # adds three more seed proofs
    test/functional/tool_qsave_wallet.py --skip-proofs      # everything that needs no seed proof
    test/functional/tool_qsave_wallet_mainnet.py            # the refusals

Run from the source directory with `--configfile build/test/config.ini`.

Measured in one run of `tool_qsave_wallet.py --recovery-proof` (14 minutes)
on an 18-core machine at a load average of 370 to 400. The fee rate is
0.1 sat/vB unless stated.

| Transaction | Factor | Time for the factor | Pair, virtual bytes | Counted before the factor | Fee, satoshis |
|---|---|---|---|---|---|
| `send`, registered, P2WPKH (SLH-DSA-SHA2-128s) | 8,168 bytes | 1.5 s | 2,474 | 2,477 | 12,385 at 5 sat/vB |
| `send`, registered, P2PKH | 8,164 bytes | 1.6 s | 2,552 | 2,557 | 256 |
| `send`, registered, P2WPKH (SLH-DSA-SHA2-128f) | 17,399 bytes | 0.2 s | 4,782 | 4,785 | 9,570 at 2 sat/vB |
| `release`, registered, P2WPKH source | 8,168 bytes | 1.6 s | 2,544 | 2,544 | 255 |
| `release`, registered, Taproot source, to P2WSH | 8,126 bytes | 1.6 s | 2,559 | 2,559 | 7,677 at 3 sat/vB |
| `send`, seed proof, P2WPKH | 271,668-byte proof | 200.1 s (prover 153.7 s) | 68,356 | 79,772 | 7,978 |
| `send`, seed proof, Taproot | 281,780-byte proof | 356.4 s (prover 292.4 s) | 70,885 | 82,078 | 8,209 |
| `release`, seed proof, P2PKH source | 271,156-byte proof | 217.4 s (prover 169.9 s) | 68,308 | 79,852 | 7,986 |

A registration of 11 records in one transaction is 979 virtual bytes. The
whole test with no seed proof (`--skip-proofs`) takes 78 seconds.
