# Licensing of this repository

This repository is a fork of Bitcoin Core that implements the QSAVE rules.

## The code

All code in this repository is licensed under the MIT License. See COPYING.
That includes the consensus rules, the seed proof prover and verifier, the
test suites, the test vectors, and the wallet test code: the command-line
prover and the changes to the node's built-in wallet that exist to create
and test QSAVE transactions.

`contrib/qsave-wallet/bip39-english.txt` is the BIP39 English word list. Its
SHA-256 is `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.
Source: BIP 39, `bip-0039/english.txt` in the `bitcoin/bips` repository, byte-identical to this file. BIP 39 is under the MIT licence.

## The patents

The QSAVE rules practise patent applications owned by QKey Co. They are
licensed royalty-free to every implementer of a complete QSAVE system. A
complete system contains the protection element and the recovery element
together. The applications, the grant and the condition are set out in the
file PATENTS.

## What is not in this repository

QKey Co.'s wallet products are commercial software. QKey's wallet
implementations, its wallet factory and its chain factory are licensed by
QKey Co. on its own terms and are not published here.

Anyone may write an independent wallet against the published QSAVE
standard. That requires no licence from QKey Co. beyond the grant in
PATENTS.

## Marks

QSAVE and QKey are names of QSAVE Foundation Company Ltd and QKey Co.
Nothing in this repository licenses their use.
