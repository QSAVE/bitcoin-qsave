# QSAVE on Bitcoin Core

This repository is Bitcoin Core at upstream commit `10dfdd4b9f` (development
version 31.99.0, 29 May 2026) with the QSAVE rules added as 21 commits on
top. `git log 10dfdd4b9f..HEAD` lists them. The branch is `qsave`.

## Status

This is reference code for four BIP drafts under discussion. It runs on regtest
and on a development network. On mainnet, testnet3, testnet4 and the default
signet the QSAVE deployment is set to never active, the node loads no QSAVE
profile, and it refuses to start with an argument that selects one. The tests
that show this are listed under "Mainnet" below.

Review of the code so far is internal. An audit by an outside firm is still to
come. `KNOWN_ISSUES.md` lists the defects and unfinished parts known at this
commit. Read it before relying on any behaviour described here.

## What the rules do

After activation a spend carries a second factor beside the existing
signature: a post-quantum signature or a proof. A spend with no second factor
pays the whole coin, less the fee, to a recovery output, and the owner releases
it later with a second factor.

Two second factors are built:

- Registered route. Before advance registration ends, the owner records an
  SLH-DSA-SHA2-128s public key for an address. A later spend carries an SLH-DSA
  signature. A plain m-of-n P2SH or P2WSH multisignature script registers one
  record for each signer.
- Seed proof. The owner proves knowledge of the BIP39 seed that derives the
  address, with no registration. Four address types are covered: P2PKH,
  P2SH-P2WPKH, P2WPKH and the Taproot key path.

A coin with neither factor is spent through recovery.

## Where to read

| Subject | Path |
|---|---|
| The rule | `src/consensus/qsave/` |
| Registered route | `src/consensus/qsave/registered/`, `src/crypto/slhdsa.cpp` |
| Seed proof | `src/consensus/qsave/seedproof/`, `src/consensus/qsave/stark/` |
| Recovery and the recovery pool | `src/consensus/qsave/recovery/` |
| Activation | `src/node/qsave_activation.cpp`, `src/kernel/chainparams.cpp` |
| Test wallet (regtest and the development network) | `contrib/qsave-wallet/` |
| Limits of the rule as built | `doc/qsave/qsave-limitations.md` |
| Known defects | `KNOWN_ISSUES.md` |

The four BIP drafts are in [`doc/qsave/bips/`](doc/qsave/bips/):

- [Conditional spending](doc/qsave/bips/bip-qsave-conditional-spending.mediawiki)
- [Watermarks and the registry](doc/qsave/bips/bip-qsave-watermarks.mediawiki)
- [Seed-derivation factor](doc/qsave/bips/bip-qsave-seed-derivation-factor.mediawiki)
- [Protective recovery](doc/qsave/bips/bip-qsave-protective-recovery.mediawiki)

The BIP drafts are licensed under BSD-3-Clause.

## Build and test

Build as Bitcoin Core: see `doc/build-*.md`. Then:

    build/bin/test_bitcoin --run_test='qsave_*:!qsave_ckd_air_tests:!qsave_leaf_binding_tests:!qsave_seedproof_dishonest_tests:!qsave_unified_seed_stark_tests'
    build/test/functional/test_runner.py feature_qsave_mainnet.py feature_qsave_stopship.py

The four suites left out of that command prove and verify many seed proofs and
take far longer than the rest. Run each by name.

## Mainnet

These tests show that the rules stay inactive on mainnet and the public test
networks:

- `src/test/qsave_activation_tests.cpp`: `mainnet_parameters_are_never_active`,
  `no_profile_loads_on_mainnet_under_any_arguments`,
  `startup_check_refuses_any_profile_on_mainnet`,
  `mainnet_refuses_the_test_arguments`
- `src/test/qsave_registered_registry_tests.cpp`:
  `no_registry_on_mainnet_or_public_test_chains`
- `test/functional/feature_qsave_mainnet.py`, `feature_qsave_stopship.py`,
  `tool_qsave_wallet_mainnet.py`

## Licence

The code is under the MIT License (`COPYING`). The rules practise patent
applications owned by QKey Co., licensed royalty-free to every implementer of a
complete QSAVE system (`PATENTS`). `LICENSE-QSAVE.md` explains how the two fit.

The upstream Bitcoin Core README follows.

Bitcoin Core integration/staging tree
=====================================

https://bitcoincore.org

For an immediately usable, binary version of the Bitcoin Core software, see
https://bitcoincore.org/en/download/.

What is Bitcoin Core?
---------------------

Bitcoin Core connects to the Bitcoin peer-to-peer network to download and fully
validate blocks and transactions. It also includes a wallet and graphical user
interface, which can be optionally built.

Further information about Bitcoin Core is available in the [doc folder](/doc).

License
-------

Bitcoin Core is released under the terms of the MIT license. See [COPYING](COPYING) for more
information or see https://opensource.org/license/MIT.

Development Process
-------------------

The `master` branch is regularly built (see `doc/build-*.md` for instructions) and tested, but it is not guaranteed to be
completely stable. [Tags](https://github.com/bitcoin/bitcoin/tags) are created
regularly from release branches to indicate new official, stable release versions of Bitcoin Core.

The https://github.com/bitcoin-core/gui repository is used exclusively for the
development of the GUI. Its master branch is identical in all monotree
repositories. Release branches and tags do not exist, so please do not fork
that repository unless it is for development reasons.

The contribution workflow is described in [CONTRIBUTING.md](CONTRIBUTING.md)
and useful hints for developers can be found in [doc/developer-notes.md](doc/developer-notes.md).

Testing
-------

Testing and code review is the bottleneck for development; we get more pull
requests than we can review and test on short notice. Please be patient and help out by testing
other people's pull requests, and remember this is a security-critical project where any mistake might cost people
lots of money.

### Automated Testing

Developers are strongly encouraged to write [unit tests](src/test/README.md) for new code, and to
submit new unit tests for old code. Unit tests can be compiled and run
(assuming they weren't disabled during the generation of the build system) with: `ctest`. Further details on running
and extending unit tests can be found in [/src/test/README.md](/src/test/README.md).

There are also [regression and integration tests](/test), written
in Python.
These tests can be run (if the [test dependencies](/test) are installed) with: `build/test/functional/test_runner.py`
(assuming `build` is your build directory).

The CI (Continuous Integration) systems make sure that every pull request is tested on Windows, Linux, and macOS.
The CI must pass on all commits before merge to avoid unrelated CI failures on new pull requests.

### Manual Quality Assurance (QA) Testing

Changes should be tested by somebody other than the developer who wrote the
code. This is especially important for large or high-risk changes. It is useful
to add a test plan to the pull request description if testing the changes is
not straightforward.

Translations
------------

Changes to translations as well as new translations can be submitted to
[Bitcoin Core's Transifex page](https://explore.transifex.com/bitcoin/bitcoin/).

Translations are periodically pulled from Transifex and merged into the git repository. See the
[translation process](doc/translation_process.md) for details on how this works.

**Important**: We do not accept translation changes as GitHub pull requests because the next
pull from Transifex would automatically overwrite them again.
