# QD4 record index

Indexes 68/80-byte QD4 `OP_RETURN` payloads by block height and, for the
checkable `0x43` format, by public address tag. Serves the two lookups a
wallet needs to restore from its seed alone and to check the protection
status of an address:

```
# build/refresh the index (incremental; reorg-safe — stored block hashes are
# re-verified against the active chain and any stale suffix is rescanned, and
# a reorg BETWEEN heights of one scan is caught by previousblockhash
# continuity before a height commits, so no orphan can strand under an
# active suffix; each height commits atomically)
./qd4_indexer.py scan --rpc http://user:pass@127.0.0.1:18443 --db qd4.sqlite

# serve lookups
./qd4_indexer.py serve --db qd4.sqlite --port 8375

GET /records?from=0&to=850000   # all QD4 payloads in range (wallet matches scan tags locally)
GET /records?from=0&to=850000&meta=1  # same feed with txid/vout/height, for local checkable-tag matching
GET /tag/<24-hex>               # first-seen marks for a checkable address tag (third-party surface)
GET /status                     # tip height + hash, record count
```

Privacy: the wallet computes its secret `scan_tag` matches locally over the
`/records` payloads, so this service never learns which records belong to
which wallet. It stores no client state and takes no client
identity input beyond the query itself. `/tag` serves the deliberately public
checkable format only, and its results are marks of **unknown validity**
until reveal — a checker must present them as such, never as
verified claims. First-seen ordering is deterministic (height, transaction
position in block, output index) because the QD4 record format makes it a presumptive
priority signal.

Malformed records (bad magic, version, length, or checksum) are not indexed.
The carrier must be a real data push exactly as a node
parses it — a direct-length opcode (`0x01`–`0x4b`) or `OP_PUSHDATA1` — so a
non-push second byte such as `OP_RESERVED` (`0x50`) is not mistaken for an
80-byte length. Both the minimal and `OP_PUSHDATA1` encodings are accepted;
the payload, not the carrier, is the record (an 80-byte record must use
`OP_PUSHDATA1`, since a direct push maxes at 75 bytes).

`scan --from H` may re-scan earlier heights but is refused if it would skip
past the contiguous frontier (`last-scanned + 1`) and leave a permanent gap
that `/status` would misreport as fully scanned. A database written before
the mid-scan continuity guarantee (no schema-version marker) is rebuilt once
on open, because an orphan hidden under an active suffix in such a database cannot be
detected by tip-matching rewind alone.

Tests: `python3 test_qd4_indexer.py` (no bitcoind needed).

Status: **non-consensus contrib tool.** Nothing here touches consensus.

Requires Python 3.8+, stdlib only.
