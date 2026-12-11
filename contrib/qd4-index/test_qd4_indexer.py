#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests for qd4_indexer.py — no bitcoind required.

Covers payload extraction (carrier encodings, checksum gate), reorg rewind,
deterministic first-seen ordering, and the three HTTP endpoints.

Run:  python3 test_qd4_indexer.py
"""

from __future__ import annotations

import json
import sqlite3
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

import qd4_indexer as qi


def make_record(fmt: int, network: int = 0x03, root: bytes = b"\x11" * 32, tag: bytes = b"\xab" * 12) -> bytes:
    head = qi.QD4_MAGIC + bytes([qi.QD4_VERSION, fmt, network, 0x01, 0x01]) + b"\x00" * 8
    body = head + root + b"\x22" * 16  # scan_tag content is opaque to the indexer
    payload = body + qi.tagged_hash("QD4/v1/checksum", body)[:4]
    if fmt == qi.FORMAT_CHECKABLE:
        payload += tag
    return payload


def op_return_script(payload: bytes, pushdata1: bool = False) -> str:
    if pushdata1 or len(payload) >= qi.OP_PUSHDATA1:
        return bytes([qi.OP_RETURN, qi.OP_PUSHDATA1, len(payload)]).hex() + payload.hex()
    return bytes([qi.OP_RETURN, len(payload)]).hex() + payload.hex()


class ExtractTests(unittest.TestCase):
    def test_private_minimal_push(self):
        rec = make_record(qi.FORMAT_SINGLE)
        self.assertEqual(qi.extract_qd4_payload(op_return_script(rec)), rec)

    def test_private_pushdata1_accepted(self):
        rec = make_record(qi.FORMAT_BATCH)
        self.assertEqual(qi.extract_qd4_payload(op_return_script(rec, pushdata1=True)), rec)

    def test_checkable_pushdata1(self):
        rec = make_record(qi.FORMAT_CHECKABLE)
        self.assertEqual(len(rec), qi.LEN_CHECKABLE)
        self.assertEqual(qi.extract_qd4_payload(op_return_script(rec)), rec)

    def test_rejects_bad_checksum(self):
        rec = bytearray(make_record(qi.FORMAT_SINGLE))
        rec[64] ^= 0x01
        self.assertIsNone(qi.extract_qd4_payload(op_return_script(bytes(rec))))

    def test_rejects_wrong_magic_version_length(self):
        rec = bytearray(make_record(qi.FORMAT_SINGLE))
        rec[0] = 0x52
        self.assertIsNone(qi.extract_qd4_payload(op_return_script(bytes(rec))))
        rec = bytearray(make_record(qi.FORMAT_SINGLE))
        rec[3] = 0x02
        self.assertIsNone(qi.extract_qd4_payload(op_return_script(bytes(rec))))
        self.assertIsNone(qi.extract_qd4_payload("6a" + "20" + "00" * 32))

    def test_rejects_trailing_bytes_and_non_opreturn(self):
        rec = make_record(qi.FORMAT_SINGLE)
        self.assertIsNone(qi.extract_qd4_payload(op_return_script(rec) + "00"))
        self.assertIsNone(qi.extract_qd4_payload("76a914" + "00" * 20 + "88ac"))

    def test_rejects_op_reserved_and_non_push_second_byte(self):
        # 0x50 (OP_RESERVED) is 80 decimal but is NOT a data-push opcode, so a
        # node never pushes the trailing 80 bytes — it is not a QD4 carrier
        # even though the length would "match" (pass 5b MEDIUM).
        rec = make_record(qi.FORMAT_CHECKABLE)
        self.assertEqual(len(rec), 80)
        reserved_carrier = bytes([qi.OP_RETURN, 0x50]).hex() + rec.hex()
        self.assertIsNone(qi.extract_qd4_payload(reserved_carrier))
        # OP_PUSHDATA2 (0x4d) as a bare second byte is likewise not a direct length.
        pushdata2_like = bytes([qi.OP_RETURN, 0x4d]).hex() + rec.hex()
        self.assertIsNone(qi.extract_qd4_payload(pushdata2_like))


class FakeRpc:
    """Minimal getblockcount/getblockhash/getblock over an in-memory chain.

    A block is {"hash": str, "tx": [{"txid": str, "vout": [...]}]}.
    """

    def __init__(self, blocks: list[dict]):
        self.blocks = blocks

    def call(self, method: str, params: list):
        if method == "getblockcount":
            return len(self.blocks) - 1
        if method == "getblockhash":
            (height,) = params
            if height >= len(self.blocks):
                raise RuntimeError("block height out of range")
            return self.blocks[height]["hash"]
        if method == "getblock":
            block_hash, _verbosity = params
            for block in self.blocks:
                if block["hash"] == block_hash:
                    return block
            raise RuntimeError("unknown block")
        raise RuntimeError(f"unexpected RPC {method}")


def block(name: str, *scripts: str) -> dict:
    txs = [{"txid": f"{name}-tx{i}", "vout": [{"n": 0, "scriptPubKey": {"hex": s}}]} for i, s in enumerate(scripts)]
    return {"hash": f"hash-{name}", "tx": txs}


def link(blocks: list[dict]) -> list[dict]:
    """Chain blocks by previousblockhash, like getblock verbosity 2 reports."""
    for i, b in enumerate(blocks):
        if i > 0:
            b["previousblockhash"] = blocks[i - 1]["hash"]
    return blocks


class SwitchingRpc:
    """FakeRpc that switches from chain A to chain B after a given number of
    getblock calls — the chain reorganises BETWEEN heights of one scan pass."""

    def __init__(self, chain_a: list[dict], chain_b: list[dict], switch_after_getblocks: int):
        self.a = FakeRpc(chain_a)
        self.b = FakeRpc(chain_b)
        self.remaining = switch_after_getblocks

    def call(self, method: str, params: list):
        active = self.a if self.remaining > 0 else self.b
        result = active.call(method, params)
        if method == "getblock":
            self.remaining -= 1
        return result


class ScanAndReorgTests(unittest.TestCase):
    def setUp(self):
        self.db = qi.open_db(":memory:")
        self.private_rec = make_record(qi.FORMAT_SINGLE)
        self.checkable_rec = make_record(qi.FORMAT_CHECKABLE, tag=b"\xcd" * 12)

    def test_scan_indexes_and_orders(self):
        chain = link([
            block("g"),
            block("b1", op_return_script(self.private_rec)),
            block("b2", "6a026869", op_return_script(self.checkable_rec)),
        ])
        qi.scan(FakeRpc(chain), self.db, None, None)
        rows = self.db.execute("SELECT height, txpos, payload_hex, address_tag FROM records ORDER BY height, txpos").fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][:2], (1, 0))
        self.assertEqual(rows[0][2], self.private_rec.hex())
        self.assertIsNone(rows[0][3])
        self.assertEqual(rows[1][3], ("\xcd" * 12).encode("latin1").hex())
        self.assertEqual(qi.indexed_tip(self.db), 2)

    def test_reorg_rewinds_and_reindexes(self):
        chain_a = link([block("g"), block("b1"), block("b2", op_return_script(self.checkable_rec))])
        qi.scan(FakeRpc(chain_a), self.db, None, None)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM records").fetchone()[0], 1)

        # Reorg: b2 replaced; the record now confirms one block later in b3'.
        chain_b = link([block("g"), block("b1"), block("b2prime"), block("b3prime", op_return_script(self.checkable_rec))])
        qi.scan(FakeRpc(chain_b), self.db, None, None)
        rows = self.db.execute("SELECT height, txid FROM records").fetchall()
        self.assertEqual(rows, [(3, "b3prime-tx0")])
        self.assertEqual(
            self.db.execute("SELECT hash FROM blocks WHERE height = 2").fetchone()[0],
            "hash-b2prime",
        )

    def test_shrinking_chain_rewinds(self):
        chain_a = link([block("g"), block("b1"), block("b2", op_return_script(self.private_rec))])
        qi.scan(FakeRpc(chain_a), self.db, None, None)
        chain_b = link([block("g"), block("b1")])
        qi.scan(FakeRpc(chain_b), self.db, None, None)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM records").fetchone()[0], 0)
        self.assertEqual(qi.indexed_tip(self.db), 1)

    def test_mid_scan_reorg_strands_no_orphan(self):
        """FIX B proof: the chain reorganises BETWEEN heights of ONE scan pass.

        The pass commits A1 (with its record), then the chain switches to
        B1/B2 before height 2 is fetched. Without the previousblockhash
        continuity check the pass would commit B2 on top of the orphaned A1,
        and the next pass's tip-down rewind would stop at the matching B2 —
        stranding A1's record forever. With the check, the same pass detects
        the discontinuity, rewinds to the fork point, and re-scans.
        """
        orphan_rec = make_record(qi.FORMAT_SINGLE, root=b"\x55" * 32)
        chain_a = link([block("g"), block("a1", op_return_script(orphan_rec)), block("a2")])
        chain_b = link([block("g"), block("b1", op_return_script(self.checkable_rec)), block("b2")])
        # getblock calls before the switch: g, a1 — the switch lands between
        # committing height 1 and fetching height 2.
        rpc = SwitchingRpc(chain_a, chain_b, switch_after_getblocks=2)
        qi.scan(rpc, self.db, None, None)

        rows = self.db.execute("SELECT height, txid, payload_hex FROM records").fetchall()
        self.assertEqual(rows, [(1, "b1-tx0", self.checkable_rec.hex())])  # A1's orphan is gone
        hashes = [r[0] for r in self.db.execute("SELECT hash FROM blocks ORDER BY height").fetchall()]
        self.assertEqual(hashes, ["hash-g", "hash-b1", "hash-b2"])

        # The next reconciliation pass finds nothing to repair.
        qi.scan(FakeRpc(chain_b), self.db, None, None)
        rows_after = self.db.execute("SELECT height, txid FROM records").fetchall()
        self.assertEqual(rows_after, [(1, "b1-tx0")])

    def test_from_may_not_skip_past_the_frontier(self):
        # pass 5b HIGH: --from jumping past the contiguous frontier would leave
        # a permanent gap while /status advertised the higher tip. Refused.
        chain = link([block("g"), block("b1", op_return_script(self.private_rec))])
        qi.scan(FakeRpc(chain), self.db, None, None)  # frontier now 1
        long_chain = link([block("g"), block("b1"), block("b2"), block("b3"), block("b4")])
        with self.assertRaises(SystemExit):
            qi.scan(FakeRpc(long_chain), self.db, from_height=3, to_height=None)
        # from == frontier + 1 (== 2) is fine (contiguous extension).
        qi.scan(FakeRpc(long_chain), self.db, from_height=2, to_height=None)
        self.assertEqual(qi.indexed_tip(self.db), 4)


class SchemaMigrationTests(unittest.TestCase):
    def test_pre_continuity_db_is_rebuilt_on_open(self):
        """pass 5b HIGH: a DB written before the continuity guarantee (no
        version marker) may hide a deep orphan under an active suffix that
        tip-matching rewind cannot see — so open_db purges it for a clean
        rescan. Simulate one by writing the current schema, a poison row, and
        NO meta marker."""
        import tempfile, os

        fd, path = tempfile.mkstemp(suffix=".sqlite")
        os.close(fd)
        try:
            raw = sqlite3.connect(path)
            raw.executescript(qi.SCHEMA)
            # A stored orphan A1 under an active-looking suffix, and a record
            # anchored in it — the exact poison the old rewind kept.
            raw.execute("INSERT INTO blocks (height, hash) VALUES (0, 'hash-g'), (1, 'hash-A1'), (2, 'hash-b2')")
            raw.execute(
                "INSERT INTO records (height, txpos, txid, vout, payload_hex, format_id, network_id, address_tag)"
                " VALUES (1, 0, 'orphan-tx', 0, ?, 65, 3, NULL)",
                (make_record(qi.FORMAT_SINGLE, root=b"\x55" * 32).hex(),),
            )
            raw.execute("DELETE FROM meta")  # no version marker => pre-continuity DB
            raw.commit()
            raw.close()

            db = qi.open_db(path)
            # Purged and stamped: no stranded orphan survives the upgrade.
            self.assertEqual(db.execute("SELECT COUNT(*) FROM records").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM blocks").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0], qi.SCHEMA_VERSION)
            db.close()
        finally:
            os.unlink(path)

    def test_records_only_unmarked_db_is_also_purged(self):
        # round 3: a poison DB can have records but no blocks row for the
        # orphan's height (or a blocks row that was later reorged away). The
        # populated check must catch EITHER table, not just blocks.
        import tempfile, os

        fd, path = tempfile.mkstemp(suffix=".sqlite")
        os.close(fd)
        try:
            raw = sqlite3.connect(path)
            raw.executescript(qi.SCHEMA)
            raw.execute(
                "INSERT INTO records (height, txpos, txid, vout, payload_hex, format_id, network_id, address_tag)"
                " VALUES (7, 0, 'stray-tx', 0, ?, 65, 3, NULL)",
                (make_record(qi.FORMAT_SINGLE).hex(),),
            )
            raw.execute("DELETE FROM meta")
            raw.commit()
            raw.close()

            db = qi.open_db(path)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM records").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0], qi.SCHEMA_VERSION)
            db.close()
        finally:
            os.unlink(path)

    def test_migration_marker_persists_across_reopen(self):
        # round 3: the atomic purge+stamp must durably commit — a second open
        # of a rebuilt DB is a no-op (marker present, nothing re-purged).
        import tempfile, os

        fd, path = tempfile.mkstemp(suffix=".sqlite")
        os.close(fd)
        try:
            raw = sqlite3.connect(path)
            raw.executescript(qi.SCHEMA)
            raw.execute("INSERT INTO blocks (height, hash) VALUES (0, 'hash-g')")
            raw.execute("DELETE FROM meta")
            raw.commit()
            raw.close()

            qi.open_db(path).close()  # first open: migrates + stamps + commits
            reopened = qi.open_db(path)  # second open: marker present, no re-migration
            self.assertEqual(reopened.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0], qi.SCHEMA_VERSION)
            reopened.close()
        finally:
            os.unlink(path)

    def test_marked_and_populated_db_is_never_purged(self):
        # round 3: this is the state a concurrent second opener sees after the
        # first opener has stamped the marker AND scanned real blocks. The
        # re-read under BEGIN IMMEDIATE must find the marker present and purge
        # NOTHING — otherwise it would wipe the first opener's fresh data.
        import tempfile, os

        fd, path = tempfile.mkstemp(suffix=".sqlite")
        os.close(fd)
        try:
            raw = sqlite3.connect(path)
            raw.executescript(qi.SCHEMA)
            raw.execute("INSERT INTO blocks (height, hash) VALUES (0, 'hash-g'), (1, 'hash-b1')")
            raw.execute("INSERT INTO meta (key, value) VALUES ('schema_version', ?)", (qi.SCHEMA_VERSION,))
            raw.commit()
            raw.close()

            db = qi.open_db(path)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM blocks").fetchone()[0], 2)  # data intact
            db.close()
        finally:
            os.unlink(path)

    def test_fresh_db_is_stamped_without_purge_noise(self):
        import io
        from contextlib import redirect_stderr

        err = io.StringIO()
        with redirect_stderr(err):
            db = qi.open_db(":memory:")
        self.assertEqual(db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0], qi.SCHEMA_VERSION)
        self.assertNotIn("schema upgrade", err.getvalue())  # a fresh DB is stamped silently, not "rebuilt"


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tempfile

        cls.tmp = tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False)
        db = qi.open_db(cls.tmp.name)
        cls.checkable = make_record(qi.FORMAT_CHECKABLE, tag=b"\x01" * 12)
        cls.private = make_record(qi.FORMAT_SINGLE)
        chain = link([block("g"), block("b1", op_return_script(cls.private)), block("b2", op_return_script(cls.checkable))])
        qi.scan(FakeRpc(chain), db, None, None)
        db.close()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), qi.make_handler(cls.tmp.name))
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def get(self, path: str):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=10) as resp:
            return json.load(resp)

    def test_records_range(self):
        self.assertEqual(self.get("/records?from=0&to=1")["payloads"], [self.private.hex()])
        self.assertEqual(len(self.get("/records")["payloads"]), 2)

    def test_records_meta_mode_carries_anchor_metadata(self):
        body = self.get("/records?from=0&to=2&meta=1")
        self.assertEqual(
            body["records"],
            [
                {"payload": self.private.hex(), "txid": "b1-tx0", "vout": 0, "blockHeight": 1},
                {"payload": self.checkable.hex(), "txid": "b2-tx0", "vout": 0, "blockHeight": 2},
            ],
        )

    def test_tag_lookup_finds_checkable_only(self):
        marks = self.get(f"/tag/{('01' * 12)}")["marks"]
        self.assertEqual(len(marks), 1)
        self.assertEqual(marks[0]["blockHeight"], 2)
        self.assertEqual(self.get(f"/tag/{('ee' * 12)}")["marks"], [])

    def test_status_reports_tip_and_hash(self):
        status = self.get("/status")
        self.assertEqual(status["tip_scanned"], 2)
        self.assertEqual(status["tip_scanned_hash"], "hash-b2")
        self.assertEqual(status["records"], 2)

    def test_unknown_endpoint_and_bad_tag(self):
        with self.assertRaises(urllib.error.HTTPError):
            self.get("/nope")
        with self.assertRaises(urllib.error.HTTPError):
            self.get("/tag/notahex")

    def test_out_of_range_height_is_a_clean_400(self):
        # pass 5b LOW: an oversized height must be a 400, not an uncaught
        # OverflowError 500.
        try:
            self.get("/records?from=0&to=999999999999999999999999999999")
            self.fail("expected HTTP error")
        except urllib.error.HTTPError as err:
            self.assertEqual(err.code, 400)


if __name__ == "__main__":
    unittest.main()
