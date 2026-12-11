# Security policy

This repository is a fork of Bitcoin Core. Report a vulnerability in the QSAVE
code to support@qkey.co. The QSAVE code is `src/consensus/qsave`,
`src/crypto/slhdsa*`, the QSAVE parts of validation, the mempool, the wallet
and the RPCs, and the tools under `contrib/qsave*` and `contrib/qd4-index`.

Report a vulnerability in Bitcoin Core itself to the Bitcoin Core project, as
its own security policy describes: https://github.com/bitcoin/bitcoin/security/policy

Supported versions: the head of the `qsave` branch. The QSAVE rules are active
on regtest and on a development network only. `KNOWN_ISSUES.md` lists the
defects that are known and open at this commit.
