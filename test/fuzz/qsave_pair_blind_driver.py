#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blind mutation driver for the qsave_pair fuzz targets.

For machines without a fuzzing engine (no libFuzzer runtime, no AFL). It
mutates seed inputs with no coverage feedback and replays batches through the
plain fuzz binary (built with -DBUILD_FUZZ_BINARY=ON and sanitizers). It is a
weaker test than a coverage-guided run and is not a substitute for one.

Seeds: run the unit test with QSAVE_PAIR_FUZZ_SEED_DIR=<dir>:
    QSAVE_PAIR_FUZZ_SEED_DIR=/path build/bin/test_bitcoin --run_test=qsave_pair_carrier_tests/fuzz_seeds

Usage:
    qsave_pair_blind_driver.py <fuzz binary> <target> <seed dir> <work dir> <minutes>
"""

import hashlib
import os
import random
import shutil
import subprocess
import sys
import time

HEADER = 17  # 16 bytes of magic, 1 selector byte
INTERESTING = [0x00, 0x01, 0x02, 0x7f, 0x80, 0xfc, 0xfd, 0xfe, 0xff]


def mutate_bytes(data, rng):
    data = bytearray(data)
    if not data:
        return bytes([rng.randrange(256)])
    op = rng.randrange(9)
    pos = rng.randrange(len(data))
    if op == 0:
        data[pos] ^= 1 << rng.randrange(8)
    elif op == 1:
        data[pos] = rng.choice(INTERESTING)
    elif op == 2:
        data[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
    elif op == 3:
        del data[pos:pos + rng.randrange(1, 33)]
    elif op == 4:
        end = min(len(data), pos + rng.randrange(1, 65))
        data[pos:pos] = data[pos:end]
    elif op == 5:
        del data[pos:]
    elif op == 6:
        width = rng.choice([1, 2, 3, 4, 8])
        value = rng.choice([0, 1, 0xffffffffffffffff, 0x7fffffff, 0x10000, 400000, 400001, 81, 80, 79])
        data[pos:pos + width] = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
    elif op == 7:
        data[pos] = (data[pos] + rng.choice([1, 255])) & 0xff
    else:
        end = min(len(data), pos + rng.randrange(1, 17))
        for i in range(pos, end):
            data[i] = rng.randrange(256)
    return bytes(data)


def split_items(body):
    items, pos = [], 0
    while pos + 3 <= len(body):
        n = int.from_bytes(body[pos:pos + 3], "little")
        pos += 3
        items.append(body[pos:pos + n])
        pos += n
    return items


def join_items(items):
    return b"".join(len(i).to_bytes(3, "little") + i for i in items)


def mutate_structured(data, rng, seeds):
    """Mutations that know the witness_bundle input format."""
    if len(data) < HEADER:
        return mutate_bytes(data, rng)
    head, items = bytearray(data[:HEADER]), split_items(data[HEADER:])
    op = rng.randrange(8)
    if op == 0:
        head[16] = rng.randrange(32)
    elif op == 1 and len(items) > 1:
        i, j = rng.randrange(len(items)), rng.randrange(len(items))
        items[i], items[j] = items[j], items[i]
    elif op == 2 and items:
        del items[rng.randrange(len(items))]
    elif op == 3 and items:
        i = rng.randrange(len(items))
        items.insert(i, items[i])
    elif op == 4 and items:
        i = rng.randrange(len(items))
        items[i] = mutate_bytes(items[i], rng)
    elif op == 5:
        other = rng.choice(seeds)
        other_items = split_items(other[HEADER:])
        if other_items:
            items.insert(rng.randrange(len(items) + 1), rng.choice(other_items))
    elif op == 6 and items:
        # Split one item in two at a random point.
        i = rng.randrange(len(items))
        cut = rng.randrange(len(items[i]) + 1)
        items[i:i + 1] = [items[i][:cut], items[i][cut:]]
    else:
        head[rng.randrange(16)] ^= 1 << rng.randrange(8)
    return bytes(head) + join_items(items)


def main():
    binary, target, seed_dir, work, minutes = sys.argv[1:6]
    structured = target.endswith("witness_bundle")
    rng = random.Random(int(os.environ.get("QSAVE_FUZZ_SEED", "20261208")))
    seeds = [open(os.path.join(seed_dir, f), "rb").read() for f in sorted(os.listdir(seed_dir))]
    assert seeds, "no seeds"
    crashes = os.path.join(work, "crashes")
    os.makedirs(crashes, exist_ok=True)
    env = dict(os.environ, FUZZ=target)
    deadline = time.time() + float(minutes) * 60
    executions = batches = crash_count = 0
    seen = set()

    def run(path):
        return subprocess.run([binary, path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    # The seeds themselves first.
    res = run(seed_dir)
    if res.returncode != 0:
        print(f"SEEDS FAIL rc={res.returncode}\n{res.stderr.decode(errors='replace')[-2000:]}")
        sys.exit(2)
    executions += len(seeds)

    while time.time() < deadline:
        batch = os.path.join(work, "batch")
        shutil.rmtree(batch, ignore_errors=True)
        os.makedirs(batch)
        for k in range(300):
            data = rng.choice(seeds)
            for _ in range(rng.choice([1, 1, 1, 2, 2, 3, 5, 8])):
                if structured and rng.random() < 0.6:
                    data = mutate_structured(data, rng, seeds)
                else:
                    data = mutate_bytes(data, rng)
            if rng.random() < 0.02:
                data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 600)))
            seen.add(hashlib.sha256(data).digest()[:8])
            with open(os.path.join(batch, f"{k:04d}"), "wb") as f:
                f.write(data)
        res = run(batch)
        batches += 1
        executions += 300
        if res.returncode != 0:
            # Find the input(s) that fail, one at a time.
            for name in sorted(os.listdir(batch)):
                one = run(os.path.join(batch, name))
                executions += 1
                if one.returncode != 0:
                    crash_count += 1
                    dest = os.path.join(crashes, f"crash_{crash_count:03d}")
                    shutil.copy(os.path.join(batch, name), dest)
                    with open(dest + ".stderr", "wb") as f:
                        f.write(one.stderr[-8000:])
                    print(f"CRASH {dest} rc={one.returncode}", flush=True)
        if batches % 50 == 0:
            print(f"progress batches={batches} executions={executions} distinct={len(seen)} crashes={crash_count}", flush=True)
    print(f"DONE target={target} seeds={len(seeds)} batches={batches} executions={executions} "
          f"distinct_inputs={len(seen)} crashes={crash_count} minutes={minutes}", flush=True)


if __name__ == "__main__":
    main()
