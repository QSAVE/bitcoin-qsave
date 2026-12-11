#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QD4 record indexer.

Indexes 68/80-byte QD4 OP_RETURN payloads by height and (for the checkable
0x43 format) by address tag, by scanning blocks over bitcoind JSON-RPC.
Serves the two lookups a wallet needs:

    GET /records?from=<height>&to=<height>   -> {"payloads": ["<hex>", ...]}
    GET /tag/<24-hex-chars>                  -> {"marks": [{"txid","vout","blockHeight"}, ...]}
    GET /status                              -> {"tip_scanned": H, "tip_scanned_hash": "...", "records": N}

Privacy property (from the QD4 record format): the wallet computes its secret scan_tag
matches locally over /records payloads; this service never learns which
records belong to which wallet. /tag lookups are for the deliberately public
checkable format only. The service stores no client state and takes no
client identity input beyond the query itself.

Reorg safety: every scanned block's hash is stored. A scan first rewinds any
suffix whose stored hashes no longer lie on the active chain (stale blocks'
records are deleted), then extends from the last common block. During the
scan itself, every fetched block must declare the stored block below it as
its parent (previousblockhash continuity); a mismatch means the chain moved
mid-scan, and the scan rewinds to the fork point and resumes rather than
committing an orphaned height under an active suffix. Each height commits
atomically (records first, block row last in one transaction), so a killed
scan can never leave a height's records without the block hash that
guards them. First-seen ordering (presumptive priority in the QD4 record format) is
deterministic: block height, then transaction position within the block,
then output index.

This is a non-consensus contrib tool. The production home for this index is
an RPC inside the daemon; this script exists so wallet restoration and the
status check can run before that RPC exists. Stdlib only; no external
dependencies.

Usage:
    qd4_indexer.py scan  --rpc http://user:pass@127.0.0.1:18443 --db qd4.sqlite [--from H] [--to H]
    qd4_indexer.py serve --db qd4.sqlite --port 8375
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sqlite3
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

QD4_MAGIC = b"QD4"
QD4_VERSION = 0x01
FORMAT_SINGLE, FORMAT_BATCH, FORMAT_CHECKABLE = 0x41, 0x42, 0x43
LEN_PRIVATE, LEN_CHECKABLE = 68, 80
OP_RETURN, OP_PUSHDATA1 = 0x6A, 0x4C


def tagged_hash(tag: str, data: bytes) -> bytes:
    th = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(th + th + data).digest()


def extract_qd4_payload(script_hex: str) -> bytes | None:
    """Return the QD4 payload if the script is OP_RETURN + one push of it.

    The push must be a REAL data push, exactly as a Bitcoin node parses it:
    a direct-length opcode (0x01..0x4b, up to 75 bytes) or OP_PUSHDATA1. Any
    other second byte — OP_RESERVED (0x50), OP_PUSHDATA2/4, an opcode — is NOT
    a length and its "payload" was never pushed, so it is not a QD4 carrier.
    The minimal and OP_PUSHDATA1 encodings are both accepted (the wallet emits
    minimal; the QD4 record format asks for a scan for 68/80-byte records, not one encoding), but
    an 80-byte record cannot use a direct-length push (max 75) — it needs
    OP_PUSHDATA1.
    """
    try:
        script = bytes.fromhex(script_hex)
    except ValueError:
        return None
    if len(script) < 2 or script[0] != OP_RETURN:
        return None
    if len(script) >= 3 and script[1] == OP_PUSHDATA1:
        payload = script[3:]
        declared = script[2]
    elif 0x01 <= script[1] <= 0x4b:  # direct-length data push only (never OP_RESERVED/opcodes)
        payload = script[2:]
        declared = script[1]
    else:
        return None
    if declared != len(payload) or len(payload) not in (LEN_PRIVATE, LEN_CHECKABLE):
        return None
    if payload[:3] != QD4_MAGIC or payload[3] != QD4_VERSION:
        return None
    fmt = payload[4]
    if fmt in (FORMAT_SINGLE, FORMAT_BATCH) and len(payload) != LEN_PRIVATE:
        return None
    if fmt == FORMAT_CHECKABLE and len(payload) != LEN_CHECKABLE:
        return None
    if fmt not in (FORMAT_SINGLE, FORMAT_BATCH, FORMAT_CHECKABLE):
        return None
    if payload[64:68] != tagged_hash("QD4/v1/checksum", payload[:64])[:4]:
        return None  # malformed records are not indexed
    return payload


class Rpc:
    def __init__(self, url: str):
        parsed = urlparse(url)
        self.endpoint = f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"
        credentials = f"{parsed.username or ''}:{parsed.password or ''}"
        self.auth = base64.b64encode(credentials.encode()).decode()

    def call(self, method: str, params: list):
        body = json.dumps({"jsonrpc": "1.0", "id": "qd4-indexer", "method": method, "params": params}).encode()
        req = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Basic {self.auth}"},
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            reply = json.load(resp)
        if reply.get("error"):
            raise RuntimeError(f"RPC {method} failed: {reply['error']}")
        return reply["result"]


# 2 = mid-scan continuity guarantee (pass 5b). A DB written before this may
# hold an orphan under an active suffix (the pre-continuity-fix race), which
# rewind_stale_suffix cannot detect once the tip matches — so such a DB is
# rebuilt once on open.
SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    height INTEGER PRIMARY KEY,
    hash   TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    height      INTEGER NOT NULL,
    txpos       INTEGER NOT NULL,
    txid        TEXT    NOT NULL,
    vout        INTEGER NOT NULL,
    payload_hex TEXT    NOT NULL,
    format_id   INTEGER NOT NULL,
    network_id  INTEGER NOT NULL,
    address_tag TEXT,
    PRIMARY KEY (txid, vout)
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_records_height ON records(height);
CREATE INDEX IF NOT EXISTS idx_records_tag ON records(address_tag) WHERE address_tag IS NOT NULL;
"""


def open_db(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    legacy = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='records'").fetchone()
    if legacy and not db.execute("SELECT name FROM pragma_table_info('records') WHERE name='txpos'").fetchone():
        # Pre-reorg-safety schema: no per-block hashes to rewind against, so
        # the only safe upgrade is a rescan from genesis.
        db.executescript("DROP TABLE records; DROP TABLE IF EXISTS state;")
    db.executescript(SCHEMA)
    # Continuity migration: a populated DB with no version marker was written
    # by a scanner that did not enforce mid-scan parent continuity and may
    # hide an orphan under an active suffix. We cannot cheaply prove it clean,
    # so purge and rescan once. A fresh (empty) DB is just stamped. The purge
    # AND the stamp commit in ONE transaction, so a crash cannot leave a
    # half-migrated, still-unmarked DB (e.g. records gone but blocks kept).
    # "Populated" means EITHER table has rows — a records-only DB is a poison
    # case too.
    if db.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone() is None:
        # Take the write lock FIRST, then re-read the marker and the populated
        # state INSIDE the transaction. Reading them before the lock is a
        # TOCTOU: a concurrent opener could stamp+scan between our read and our
        # lock, and we would then purge its freshly-scanned blocks. Re-reading
        # under BEGIN IMMEDIATE makes the check-and-act atomic.
        db.execute("BEGIN IMMEDIATE")
        try:
            already_marked = db.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone() is not None
            populated = (
                db.execute("SELECT 1 FROM blocks LIMIT 1").fetchone() is not None
                or db.execute("SELECT 1 FROM records LIMIT 1").fetchone() is not None
            )
            purged = False
            if not already_marked:
                if populated:
                    db.execute("DELETE FROM records")
                    db.execute("DELETE FROM blocks")
                    purged = True
                db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
            db.commit()
        except Exception:
            db.rollback()
            raise
        if purged:
            # Announced only AFTER the commit succeeds.
            print("schema upgrade: rebuilt index for the mid-scan continuity guarantee", file=sys.stderr)
    return db


def indexed_tip(db: sqlite3.Connection) -> int | None:
    row = db.execute("SELECT MAX(height) FROM blocks").fetchone()
    return row[0] if row and row[0] is not None else None


def rewind_stale_suffix(rpc: Rpc, db: sqlite3.Connection, chain_tip: int) -> int | None:
    """Delete indexed blocks (and their records) no longer on the active
    chain. Returns the last indexed height that still matches, or None."""
    height = indexed_tip(db)
    while height is not None:
        stored = db.execute("SELECT hash FROM blocks WHERE height = ?", (height,)).fetchone()
        if stored is None:
            height -= 1
            continue
        if height <= chain_tip and rpc.call("getblockhash", [height]) == stored[0]:
            return height
        db.execute("DELETE FROM records WHERE height = ?", (height,))
        db.execute("DELETE FROM blocks WHERE height = ?", (height,))
        print(f"reorg: dropped stale block at height {height}", file=sys.stderr)
        height = indexed_tip(db)
    return None


def scan(rpc: Rpc, db: sqlite3.Connection, from_height: int | None, to_height: int | None) -> None:
    chain_tip = rpc.call("getblockcount", [])
    last_good = rewind_stale_suffix(rpc, db, chain_tip)
    db.commit()
    frontier = last_good + 1 if last_good is not None else 0
    # --from may re-scan earlier heights but MUST NOT skip past the contiguous
    # frontier: a gap would leave the index permanently incomplete while
    # /status (MAX block height) advertised the higher tip as fully scanned.
    if from_height is not None and from_height > frontier:
        raise SystemExit(
            f"--from {from_height} would skip past the contiguous frontier (height {frontier}); "
            f"pass --from {frontier} or lower, or omit it to resume"
        )
    start = from_height if from_height is not None else frontier
    end = min(to_height, chain_tip) if to_height is not None else chain_tip
    found = 0
    height = start
    while height <= end:
        block_hash = rpc.call("getblockhash", [height])
        block = rpc.call("getblock", [block_hash, 2])

        # Parent-hash continuity: the fetched block must extend the block we
        # committed directly below it. A mismatch means the chain reorganised
        # BETWEEN heights of this very scan — without this check the already-
        # committed orphan would sit under an active suffix and the next
        # pass's tip-down rewind would stop above it, stranding it forever.
        if height > 0:
            stored_parent = db.execute("SELECT hash FROM blocks WHERE height = ?", (height - 1,)).fetchone()
            declared_parent = block.get("previousblockhash")
            if stored_parent is not None and declared_parent != stored_parent[0]:
                print(f"reorg mid-scan at height {height}: rewinding to fork point", file=sys.stderr)
                chain_tip = rpc.call("getblockcount", [])
                last_good = rewind_stale_suffix(rpc, db, chain_tip)
                db.commit()
                end = min(to_height, chain_tip) if to_height is not None else chain_tip
                height = last_good + 1 if last_good is not None else 0
                continue

        # One height = one transaction: records first, the guarding block row
        # last, committed together. A killed scan leaves only complete heights.
        db.execute("DELETE FROM records WHERE height = ?", (height,))  # idempotent re-scan of a height
        for txpos, tx in enumerate(block["tx"]):
            for vout in tx["vout"]:
                payload = extract_qd4_payload(vout["scriptPubKey"]["hex"])
                if payload is None:
                    continue
                fmt = payload[4]
                tag = payload[68:80].hex() if fmt == FORMAT_CHECKABLE else None
                db.execute(
                    "INSERT OR REPLACE INTO records (height, txpos, txid, vout, payload_hex, format_id, network_id, address_tag)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (height, txpos, tx["txid"], vout["n"], payload.hex(), fmt, payload[5], tag),
                )
                found += 1
        db.execute("INSERT OR REPLACE INTO blocks (height, hash) VALUES (?, ?)", (height, block_hash))
        db.commit()
        if height % 1000 == 0 or height == end:
            print(f"scanned to height {height} ({found} QD4 records this run)", file=sys.stderr)
        height += 1
    print(f"done: heights {start}..{end}, {found} records", file=sys.stderr)


_INT64_MAX = 2**63 - 1


def _bounded_height(raw: str) -> int:
    """Parse a height query param, rejecting anything outside signed 64-bit."""
    value = int(raw)  # ValueError → caught by the handler as a 400
    if value < 0 or value > _INT64_MAX:
        raise ValueError(f"height out of range: {raw}")
    return value


def make_handler(db_path: str):
    class Handler(BaseHTTPRequestHandler):
        def _json(self, code: int, obj) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
            db = sqlite3.connect(db_path)
            try:
                parsed = urlparse(self.path)
                if parsed.path == "/records":
                    query = parse_qs(parsed.query)
                    # Clamp to signed 64-bit: an out-of-range height is a
                    # malformed request, not an uncaught OverflowError in the
                    # sqlite binding (which would 500 instead of a clean 400).
                    lo = _bounded_height(query.get("from", ["0"])[0])
                    hi = _bounded_height(query.get("to", ["2147483647"])[0])
                    with_meta = query.get("meta", ["0"])[0] == "1"
                    rows = db.execute(
                        "SELECT payload_hex, txid, vout, height FROM records WHERE height BETWEEN ? AND ?"
                        " ORDER BY height, txpos, vout",
                        (lo, hi),
                    ).fetchall()
                    if with_meta:
                        # Height-range feed with anchor metadata: lets a wallet
                        # match checkable tags LOCALLY (no script fingerprint
                        # ever sent) and still report where a mark is anchored.
                        self._json(
                            200,
                            {
                                "records": [
                                    {"payload": p, "txid": t, "vout": v, "blockHeight": h}
                                    for p, t, v, h in rows
                                ]
                            },
                        )
                    else:
                        self._json(200, {"payloads": [r[0] for r in rows]})
                elif match := re.fullmatch(r"/tag/([0-9a-f]{24})", parsed.path):
                    rows = db.execute(
                        "SELECT txid, vout, height FROM records WHERE address_tag = ?"
                        " ORDER BY height, txpos, vout",
                        (match.group(1),),
                    ).fetchall()
                    self._json(200, {"marks": [{"txid": t, "vout": v, "blockHeight": h} for t, v, h in rows]})
                elif parsed.path == "/status":
                    tip = db.execute("SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1").fetchone()
                    count = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
                    self._json(
                        200,
                        {
                            "tip_scanned": tip[0] if tip else None,
                            "tip_scanned_hash": tip[1] if tip else None,
                            "records": count,
                        },
                    )
                else:
                    self._json(404, {"error": "unknown endpoint"})
            except (ValueError, sqlite3.Error) as err:
                self._json(400, {"error": str(err)})
            finally:
                db.close()

        def log_message(self, fmt: str, *args) -> None:
            pass  # quiet; this is a local service

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="scan blocks for QD4 records")
    scan_parser.add_argument("--rpc", required=True, help="bitcoind RPC URL, http://user:pass@host:port")
    scan_parser.add_argument("--db", required=True)
    scan_parser.add_argument("--from", dest="from_height", type=int, default=None)
    scan_parser.add_argument("--to", dest="to_height", type=int, default=None)
    serve_parser = sub.add_parser("serve", help="serve index lookups over HTTP")
    serve_parser.add_argument("--db", required=True)
    serve_parser.add_argument("--port", type=int, default=8375)
    args = parser.parse_args()

    if args.command == "scan":
        scan(Rpc(args.rpc), open_db(args.db), args.from_height, args.to_height)
    else:
        open_db(args.db).close()  # ensure schema exists before serving
        server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.db))
        print(f"serving QD4 index on 127.0.0.1:{args.port}", file=sys.stderr)
        server.serve_forever()


if __name__ == "__main__":
    main()
