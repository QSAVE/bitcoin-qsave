#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate (and verify) the QSAVE Poseidon round constants and MDS matrix from a
nothing-up-my-sleeve seed.

The constants baked into src/consensus/qsave/stark/poseidon.h are produced ONLY by
the deterministic procedure below, so anyone can reproduce and audit them. The C++
unit test qsave_poseidon_tests.cpp re-derives them at test time and asserts byte
equality, and also pins the Poseidon permutation/sponge outputs (computed here as an
independent reference) so a silent change to constants, schedule, S-box or MDS is
caught.

Goldilocks field:  p = 2^64 - 2^32 + 1.
Width 12, rate 8, capacity 4, S-box x^7, schedule 4 full / 22 partial / 4 full.

Round constants:  rc[i] = LE64( SHA256(seed || "rc"  || LE32(i)     )[0:8] ) mod p
MDS (Cauchy):      x[i]  = LE64( SHA256(seed || "mds" || LE32(i)     )[0:8] ) mod p   (i=0..11)
                   y[j]  = LE64( SHA256(seed || "mds" || LE32(12+j)  )[0:8] ) mod p   (j=0..11)
                   M[i][j] = (x[i] - y[j])^{-1} mod p
A Cauchy matrix is MDS iff all x[i], y[j] are distinct and x[i] != y[j] (asserted).

Usage:
    tools/gen_poseidon_constants.py            # print constants + KAT vectors
    tools/gen_poseidon_constants.py --cpp      # emit the poseidon.h constant arrays
    tools/gen_poseidon_constants.py --emit-trace-hash-v2-kats
                                               # emit ONLY the TraceHashV2 KAT block
"""
import hashlib
import sys

P = 0xFFFFFFFF00000001  # 2^64 - 2^32 + 1
SEED = b"Bitcoin_OP_ZKSTARKVERIFY_Poseidon_Goldilocks_w12_alpha7"
WIDTH, RATE, CAP = 12, 8, 4
FULL, PARTIAL = 8, 22
HALF_FULL = FULL // 2


def _fe(tag: bytes, i: int) -> int:
    return int.from_bytes(hashlib.sha256(SEED + tag + i.to_bytes(4, "little")).digest()[:8], "little") % P


def round_constants() -> list[int]:
    return [_fe(b"rc", i) for i in range((FULL + PARTIAL) * WIDTH)]


def mds_matrix() -> list[int]:
    x = [_fe(b"mds", i) for i in range(WIDTH)]
    y = [_fe(b"mds", WIDTH + j) for j in range(WIDTH)]
    assert len(set(x)) == WIDTH and len(set(y)) == WIDTH, "x/y not distinct"
    assert all(x[i] != y[j] for i in range(WIDTH) for j in range(WIDTH)), "x_i == y_j (not Cauchy/MDS)"
    return [pow((x[i] - y[j]) % P, P - 2, P) for i in range(WIDTH) for j in range(WIDTH)]


# --- independent reference implementation of the permutation/sponge (for KAT) ---
def _pow7(a: int) -> int:
    a2 = a * a % P
    a4 = a2 * a2 % P
    return a * a2 % P * a4 % P


def _mds_apply(state: list[int], mds: list[int]) -> list[int]:
    return [sum(mds[i * WIDTH + j] * state[j] for j in range(WIDTH)) % P for i in range(WIDTH)]


def permute(state: list[int], rc: list[int], mds: list[int]) -> list[int]:
    state = state[:]
    rnd = 0
    for _ in range(HALF_FULL):
        state = [(state[i] + rc[rnd * WIDTH + i]) % P for i in range(WIDTH)]
        state = [_pow7(s) for s in state]
        state = _mds_apply(state, mds); rnd += 1
    for _ in range(PARTIAL):
        state = [(state[i] + rc[rnd * WIDTH + i]) % P for i in range(WIDTH)]
        state[0] = _pow7(state[0])
        state = _mds_apply(state, mds); rnd += 1
    for _ in range(HALF_FULL):
        state = [(state[i] + rc[rnd * WIDTH + i]) % P for i in range(WIDTH)]
        state = [_pow7(s) for s in state]
        state = _mds_apply(state, mds); rnd += 1
    return state


def poseidon_hash(inp: list[int], rc: list[int], mds: list[int]) -> list[int]:
    state = [0] * WIDTH
    state[WIDTH - 1] = (state[WIDTH - 1] + len(inp)) % P  # length-in-capacity domain sep
    pos = 0
    while pos < len(inp):
        chunk = min(RATE, len(inp) - pos)
        for i in range(chunk):
            state[i] = (state[i] + inp[pos + i]) % P
        pos += chunk
        state = permute(state, rc, mds)
    if len(inp) == 0:
        state = permute(state, rc, mds)
    return state[:CAP]


# --- TraceHashV2 = QSAVE-Poseidon-C12 (STK1 v0x07) ---
# Single-permutation domain/length-tagged compression over the standard-schedule
# permutation above: state = input (12 wide, caller-placed cols 0..input_len-1);
# state[11] += 256*block_tag + input_len (ADDITIVE, not assignment — the 3-claim
# BINDING block's 12-element input occupies col 11); PoseidonPermute; state[0..3].
BLOCK_TAG_CX, BLOCK_TAG_KEY, BLOCK_TAG_OUT_COMMIT, BLOCK_TAG_AMOUNT, BLOCK_TAG_BINDING = 1, 2, 3, 4, 5


def trace_hash_v2(state: list[int], block_tag: int, input_len: int,
                  rc: list[int] | None = None, mds: list[int] | None = None) -> list[int]:
    assert len(state) == WIDTH
    if rc is None:
        rc = round_constants()
    if mds is None:
        mds = mds_matrix()
    st = [s % P for s in state]
    st[WIDTH - 1] = (st[WIDTH - 1] + (256 * block_tag + input_len)) % P
    st = permute(st, rc, mds)
    return st[:CAP]


def trace_hash_v1(state: list[int], mds: list[int]) -> list[int]:
    """v0x06 TraceHash reference (constant-free, 15x sbox-all+MDS). Kept ONLY to
    demonstrate the multiplicative-equivariance weakness that the V2 negative
    tests pin. Delete together with the C++ TraceHash."""
    st = [s % P for s in state]
    for _ in range(15):
        st = [_pow7(s) for s in st]
        st = _mds_apply(st, mds)
    return st[:4]


def sixth_root_of_unity() -> int:
    c = pow(7, (P - 1) // 6, P)  # 7 = Fp::GENERATOR
    assert pow(c, 6, P) == 1 and pow(c, 2, P) != 1 and pow(c, 3, P) != 1  # primitive
    return c


def _pad12(vals: list[int]) -> list[int]:
    assert len(vals) <= WIDTH
    return list(vals) + [0] * (WIDTH - len(vals))


def trace_hash_v2_kat_lines(rc: list[int], mds: list[int]) -> list[str]:
    lines = []

    def emit(name, digest):
        lines.append(f"{name} = {{ {', '.join('0x%016xULL' % v for v in digest)} }}")

    def v2(vals, tag, ln):
        return trace_hash_v2(_pad12(vals), tag, ln, rc, mds)

    emit("TraceHashV2(zero, CX, 4)", v2([], BLOCK_TAG_CX, 4))
    emit("TraceHashV2([1], CX, 4)", v2([1], BLOCK_TAG_CX, 4))
    emit("TraceHashV2([1,2,3,4], CX, 4)", v2([1, 2, 3, 4], BLOCK_TAG_CX, 4))
    emit("TraceHashV2([1..8], KEY, 8)", v2([1, 2, 3, 4, 5, 6, 7, 8], BLOCK_TAG_KEY, 8))
    emit("TraceHashV2([1..9], OUT_COMMIT, 9)", v2(list(range(1, 10)), BLOCK_TAG_OUT_COMMIT, 9))
    emit("TraceHashV2([1,2,3,4,5], AMOUNT, 5)", v2([1, 2, 3, 4, 5], BLOCK_TAG_AMOUNT, 5))
    emit("TraceHashV2([1..12], BINDING, 12)", v2(list(range(1, 13)), BLOCK_TAG_BINDING, 12))
    # Tag-collision negative pairs: identical pre-tag state under three (tag,len)
    # combos. All three collide to ONE digest under v0x06 TraceHash (no tag input)
    # and MUST be pairwise distinct under TraceHashV2.
    s = [1, 2, 3, 4]
    a = v2(s, BLOCK_TAG_CX, 4)
    b = v2(s, BLOCK_TAG_BINDING, 4)
    k = v2(s, BLOCK_TAG_KEY, 8)
    assert a != b and a != k and b != k, "cross-tag collision"
    emit("TraceHashV2([1,2,3,4], BINDING, 4)", b)
    emit("TraceHashV2([1,2,3,4], KEY, 8)", k)
    emit("TraceHashV1([1,2,3,4])", trace_hash_v1(_pad12(s), mds))
    # Equivariance-dead pair: c = primitive 6th root of unity. v0x06 satisfies
    # TraceHash(c*x) == c*TraceHash(x) ((c*s)^7 = c*s^7 since c^6=1; MDS linear);
    # TraceHashV2's ARC round constants must kill that symmetry.
    c = sixth_root_of_unity()
    lines.append(f"sixth_root_c = 0x{c:016x}ULL")
    x = _pad12([1, 2, 3, 4])
    cx = [c * e % P for e in x]
    v1l = trace_hash_v1(cx, mds)
    v1r = [c * o % P for o in trace_hash_v1(x, mds)]
    assert v1l == v1r, "v0x06 TraceHash must be c-equivariant"
    lhs = v2(cx, BLOCK_TAG_CX, 4)
    rhs = [c * o % P for o in v2(x, BLOCK_TAG_CX, 4)]
    assert lhs != rhs, "TraceHashV2 must NOT be c-equivariant"
    emit("TraceHashV2(c*[1,2,3,4], CX, 4)", lhs)
    emit("c*TraceHashV2([1,2,3,4], CX, 4)", rhs)
    return lines


def main() -> int:
    rc = round_constants()
    mds = mds_matrix()
    if "--emit-trace-hash-v2-kats" in sys.argv:
        for line in trace_hash_v2_kat_lines(rc, mds):
            print(line)
        return 0
    if "--cpp" in sys.argv:
        for i, v in enumerate(rc):
            end = "\n" if i % 4 == 3 else " "
            print(f"0x{v:016x}ULL,", end=end)
        print("\n--- MDS ---")
        for i, v in enumerate(mds):
            end = "\n" if i % 4 == 3 else " "
            print(f"0x{v:016x}ULL,", end=end)
        return 0
    print(f"round constants: {len(rc)}  MDS entries: {len(mds)}")
    # KAT vectors consumed by qsave_poseidon_tests.cpp (independent reference):
    kats = {
        "PoseidonHash([1,2,3,4])": poseidon_hash([1, 2, 3, 4], rc, mds),
        "PoseidonHash([])": poseidon_hash([], rc, mds),
        "PoseidonMerkleHash([1,2,3,4],[5,6,7,8])": poseidon_hash([1, 2, 3, 4, 5, 6, 7, 8], rc, mds),
    }
    for name, d in kats.items():
        print(f"{name} = {{ {', '.join('0x%016xULL' % v for v in d)} }}")
    for line in trace_hash_v2_kat_lines(rc, mds):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
