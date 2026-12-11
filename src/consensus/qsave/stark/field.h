// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_QSAVE_STARK_FIELD_H
#define BITCOIN_CONSENSUS_QSAVE_STARK_FIELD_H

#include <cassert>
#include <cstdint>

// __uint128_t is a GCC/Clang extension. On MSVC, we use the _umul128 intrinsic
// for 64-bit x 64-bit -> 128-bit multiplication. See secp256k1/src/int128_impl.h for reference.
// This file provides portable 128-bit arithmetic across all platforms:
// - GCC/Clang: use native __uint128_t (ReduceFull)
// - MSVC / no-__int128: emulate the 128-bit reduction with 64-bit add/sub-with-carry
//   (ReduceFull64) and a carry-correct manual 64x64->128 multiply.
// CONSENSUS-CRITICAL: every platform MUST compute the SAME Fp product, or nodes
// would derive different Fiat-Shamir challenges / FRI results / Merkle roots and
// split. ReduceFull64 is an exact bit-for-bit emulation of ReduceFull and is
// cross-checked against it over random products by the Fp_reduce_cross unit test
// (src/test/qsave_stark_tests.cpp), which runs on the __int128 reference build.

#ifdef _MSC_VER
  #include <intrin.h>
  #pragma intrinsic(_umul128)
#endif

namespace QSAVE::stark {

/**
 * Goldilocks prime field: Fp where p = 2^64 - 2^32 + 1
 *
 * This field is chosen for STARK verification because:
 * - 64-bit elements fit in a single register
 * - p-1 = 2^32 * (2^32 - 1) supports large NTT domains (up to 2^32)
 * - Reduction is efficient using the special form of p
 * - Used in production STARK systems (Plonky2, Polygon Miden)
 */
struct Fp {
    static constexpr uint64_t MODULUS = 0xFFFFFFFF00000001ULL; // 2^64 - 2^32 + 1
    static constexpr uint64_t GENERATOR = 7; // primitive root of Fp
    /** Precomputed 2^{-1} mod p = (p+1)/2 = 0x7FFFFFFF80000001 */
    static constexpr uint64_t TWO_INV_RAW = 0x7FFFFFFF80000001ULL;

    uint64_t m_val;

    constexpr Fp() : m_val(0) {}
    constexpr explicit Fp(uint64_t val) : m_val(Reduce(val)) {}

    /** Reduce a value that is already < 2*MODULUS to canonical form [0, MODULUS). */
    static constexpr uint64_t Reduce(uint64_t x)
    {
        // If x >= MODULUS, subtract. Since x < 2*MODULUS after most ops, one subtraction suffices.
        return x >= MODULUS ? x - MODULUS : x;
    }

    /** Reduce a 128-bit product modulo p = 2^64 - 2^32 + 1 (GCC/Clang constexpr version).
     *
     *  Given x = hi * 2^64 + lo, we want x mod p.
     *  Since 2^64 ≡ 2^32 - 1 (mod p), we have:
     *    x ≡ lo + hi * (2^32 - 1) (mod p)
     *      = lo + hi*2^32 - hi
     *
     *  This version is constexpr and available on GCC/Clang with __uint128_t.
     */
#ifdef __SIZEOF_INT128__
    static constexpr uint64_t ReduceFull(__uint128_t x)
    {
        uint64_t lo = static_cast<uint64_t>(x);
        uint64_t hi = static_cast<uint64_t>(x >> 64);

        __uint128_t mid = (static_cast<__uint128_t>(hi) << 32) - hi;
        __uint128_t result = static_cast<__uint128_t>(lo) + mid;

        uint64_t r_lo = static_cast<uint64_t>(result);
        uint64_t r_hi = static_cast<uint64_t>(result >> 64);

        if (r_hi == 0) {
            return Reduce(r_lo);
        }

        __uint128_t final_val = static_cast<__uint128_t>(r_lo) + (static_cast<__uint128_t>(r_hi) << 32) - r_hi;
        uint64_t f_lo = static_cast<uint64_t>(final_val);
        uint64_t f_hi = static_cast<uint64_t>(final_val >> 64);

        if (f_hi == 0) {
            return Reduce(f_lo);
        }

        uint64_t val = f_lo + (f_hi << 32) - f_hi;
        return Reduce(val);
    }
#endif

    /** Reduce a 128-bit product (hi:lo) modulo p for platforms without __uint128_t
     *  (MSVC, exotic toolchains). This is an EXACT bit-for-bit emulation of
     *  ReduceFull() above, performed with explicit 64-bit add/sub-with-carry on
     *  (high:low) pairs so the result is byte-identical to the __uint128_t path.
     *  Not constexpr (the __int128 path is the constexpr one).
     *
     *  Each fold uses 2^64 ≡ 2^32 - 1 (mod p): for a 128-bit value (h:l),
     *      (h:l) ≡ l + h*(2^32 - 1) = l + (h<<32) - h  (mod p).
     *  ReduceFull applies this fold up to three times; we mirror it precisely.
     */
    static uint64_t ReduceFull64(uint64_t lo, uint64_t hi)
    {
        // fold(h, l) computes (l + (h<<32) - h) as a full 128-bit (out_hi:out_lo).
        // (h<<32) as 128-bit is (h>>32 : h<<32); subtract h (64-bit) with borrow;
        // then add l (64-bit) with carry.
        auto fold = [](uint64_t h, uint64_t l, uint64_t& out_hi) -> uint64_t {
            uint64_t shl_lo = h << 32;            // low 64 of (h << 32)
            uint64_t shl_hi = h >> 32;            // high 64 of (h << 32)
            uint64_t mid_lo = shl_lo - h;         // (shl_hi:shl_lo) - h
            uint64_t borrow = (shl_lo < h) ? 1u : 0u;
            uint64_t mid_hi = shl_hi - borrow;
            uint64_t res_lo = l + mid_lo;          // + l
            uint64_t carry = (res_lo < l) ? 1u : 0u;
            out_hi = mid_hi + carry;
            return res_lo;
        };

        uint64_t r_hi;
        uint64_t r_lo = fold(hi, lo, r_hi);
        if (r_hi == 0) return Reduce(r_lo);

        uint64_t f_hi;
        uint64_t f_lo = fold(r_hi, r_lo, f_hi);
        if (f_hi == 0) return Reduce(f_lo);

        // f_hi is tiny here (<= a few); one more fold collapses it. Mirrors
        // ReduceFull's final `f_lo + (f_hi<<32) - f_hi` (f_hi<<32 cannot overflow).
        uint64_t val = f_lo + (f_hi << 32) - f_hi;
        return Reduce(val);
    }

    static constexpr Fp Zero() { Fp r; r.m_val = 0; return r; }
    static constexpr Fp One() { Fp r; r.m_val = 1; return r; }
    static constexpr Fp FromRaw(uint64_t raw) { Fp r; r.m_val = raw; return r; }

    constexpr bool IsZero() const { return m_val == 0; }

    constexpr Fp operator+(const Fp& other) const
    {
        uint64_t sum = m_val + other.m_val;
        // Detect overflow: if sum < m_val, we overflowed 2^64
        // Also need to reduce if sum >= MODULUS
        if (sum < m_val || sum >= MODULUS) {
            // When overflow: sum wrapped around, actual value = sum + 2^64
            // 2^64 mod p = 2^32 - 1 = 0xFFFFFFFF
            // But simpler: if overflow, sum is already < p since both operands < p,
            // so sum + 2^64 - p = sum - (p - 2^64) = sum + 2^32 - 1 = sum + 0xFFFFFFFF
            if (sum < m_val) {
                // Overflow case: result = m_val + other.m_val - 2^64 + 2^64 mod p
                // = sum + (2^64 mod p) = sum + 2^32 - 1
                sum += 0xFFFFFFFFULL; // 2^32 - 1
                // This might need one more reduction
                return Fp::FromRaw(Reduce(sum));
            }
            return Fp::FromRaw(sum - MODULUS);
        }
        return Fp::FromRaw(sum);
    }

    constexpr Fp operator-(const Fp& other) const
    {
        if (m_val >= other.m_val) {
            return Fp::FromRaw(m_val - other.m_val);
        }
        // Underflow: add MODULUS
        return Fp::FromRaw(MODULUS - other.m_val + m_val);
    }

    // Note: operator* is not constexpr when using _umul128 (MSVC).
    // On GCC/Clang, constexpr is preserved via __uint128_t.
    // This is a tradeoff: MSVC support requires runtime intrinsics.
#ifdef __SIZEOF_INT128__
    constexpr Fp operator*(const Fp& other) const
    {
        __uint128_t product = static_cast<__uint128_t>(m_val) * other.m_val;
        return Fp::FromRaw(ReduceFull(product));
    }
#else
    Fp operator*(const Fp& other) const
    {
#ifdef _MSC_VER
        // MSVC: use _umul128 intrinsic (not constexpr)
        uint64_t hi = 0;
        uint64_t lo = _umul128(m_val, other.m_val, &hi);
        return Fp::FromRaw(ReduceFull64(lo, hi));
#else
        // Fallback: carry-correct manual 64x64 -> 128 multiply.
        // product = hi_hi*2^64 + (lo_hi + hi_lo)*2^32 + lo_lo. The middle term
        // `lo_hi + hi_lo` can exceed 64 bits, so its overflow (carry1) must be
        // propagated into bit 96, not dropped.
        uint32_t a_hi = m_val >> 32;
        uint32_t a_lo = m_val & 0xFFFFFFFFULL;
        uint32_t b_hi = other.m_val >> 32;
        uint32_t b_lo = other.m_val & 0xFFFFFFFFULL;

        uint64_t lo_lo = static_cast<uint64_t>(a_lo) * b_lo;
        uint64_t lo_hi = static_cast<uint64_t>(a_lo) * b_hi;
        uint64_t hi_lo = static_cast<uint64_t>(a_hi) * b_lo;
        uint64_t hi_hi = static_cast<uint64_t>(a_hi) * b_hi;

        uint64_t cross = lo_hi + hi_lo;
        uint64_t carry1 = (cross < lo_hi) ? 1ULL : 0ULL; // bit-64 carry of the middle sum
        uint64_t lo = lo_lo + (cross << 32);
        uint64_t carry2 = (lo < lo_lo) ? 1ULL : 0ULL;    // carry out of the low add
        uint64_t hi = hi_hi + (cross >> 32) + (carry1 << 32) + carry2;

        return Fp::FromRaw(ReduceFull64(lo, hi));
#endif
    }
#endif

    constexpr Fp operator-() const
    {
        if (m_val == 0) return *this;
        return Fp::FromRaw(MODULUS - m_val);
    }

    constexpr bool operator==(const Fp& other) const { return m_val == other.m_val; }
    constexpr bool operator!=(const Fp& other) const { return m_val != other.m_val; }

    /** Modular exponentiation by squaring. */
    constexpr Fp Pow(uint64_t exp) const
    {
        Fp result = Fp::One();
        Fp base = *this;
        while (exp > 0) {
            if (exp & 1) {
                result = result * base;
            }
            base = base * base;
            exp >>= 1;
        }
        return result;
    }

    /** Modular inverse via Fermat's little theorem: a^(-1) = a^(p-2).
     *
     *  Field-level behaviour: Inv() of zero returns zero rather than
     *  signalling an error. Callers that require a true multiplicative inverse MUST
     *  reject a zero denominator BEFORE calling Inv() (the STARK verifier's
     *  boundary/FRI checks do this, returning false on a zero denominator). The
     *  silent-zero convention means a "zero denominator" condition propagates as a
     *  wrong value through later comparisons, so an affected proof fails closed
     *  rather than dividing by zero.
     */
    constexpr Fp Inv() const
    {
        if (IsZero()) return Zero();
        return Pow(MODULUS - 2);
    }

    /** x^7 S-box used in Poseidon. Computed as x^7 = x * x^2 * x^4. */
    constexpr Fp PowSeven() const
    {
        Fp x2 = *this * *this;
        Fp x4 = x2 * x2;
        return *this * x2 * x4;
    }

    /** Serialize to 8 bytes little-endian. */
    void Serialize(unsigned char out[8]) const
    {
        for (int i = 0; i < 8; i++) {
            out[i] = static_cast<unsigned char>((m_val >> (i * 8)) & 0xFF);
        }
    }

    /** Deserialize from 8 bytes little-endian. Returns false if value >= MODULUS. */
    static bool Deserialize(const unsigned char in[8], Fp& out)
    {
        uint64_t val = 0;
        for (int i = 7; i >= 0; i--) {
            val = (val << 8) | in[i];
        }
        if (val >= MODULUS) return false;
        out.m_val = val;
        return true;
    }

    /** Get the n-th root of unity (where n must be a power of 2, n <= 2^32).
     *  Uses the primitive root 7: g_n = 7^((p-1)/n). */
    static Fp RootOfUnity(uint64_t n)
    {
        // The verifier validates the domain (power-of-two, in range)
        // before this is reached; keep the debug assert but ALSO fail safe in
        // release builds (asserts are NDEBUG-stripped). An invalid n returns a
        // sentinel (Zero) so downstream NTT/FRI checks fail CLOSED rather than
        // hitting div-by-zero (n==0) or computing a silently-wrong root.
        assert(n > 0 && (n & (n - 1)) == 0 && n <= (1ULL << 32)); // power of 2, in range
        if (n == 0 || (n & (n - 1)) != 0 || n > (1ULL << 32)) return Zero();
        // p - 1 = 0xFFFFFFFF00000000 = 2^32 * (2^32 - 1)
        // (p-1)/n: n is a power of 2, so this shifts down
        uint64_t exp = (MODULUS - 1) / n;
        return Fp(GENERATOR).Pow(exp);
    }
};

/**
 * Quadratic extension field: Fp2 = Fp[x] / (x^2 - 7)
 *
 * Elements are pairs (a, b) representing a + b*x where x^2 = 7.
 */
struct Fp2 {
    Fp a; // real part
    Fp b; // imaginary part (coefficient of x)

    constexpr Fp2() : a(Fp::Zero()), b(Fp::Zero()) {}
    constexpr Fp2(Fp real, Fp imag) : a(real), b(imag) {}

    static constexpr Fp2 Zero() { return Fp2(Fp::Zero(), Fp::Zero()); }
    static constexpr Fp2 One() { return Fp2(Fp::One(), Fp::Zero()); }

    /** Non-residue: x^2 = 7 in this extension. */
    static constexpr Fp NON_RESIDUE() { return Fp::FromRaw(7); }

    constexpr bool IsZero() const { return a.IsZero() && b.IsZero(); }

    constexpr Fp2 operator+(const Fp2& other) const
    {
        return Fp2(a + other.a, b + other.b);
    }

    constexpr Fp2 operator-(const Fp2& other) const
    {
        return Fp2(a - other.a, b - other.b);
    }

    /** (a + bx)(c + dx) = (ac + 7bd) + (ad + bc)x */
    constexpr Fp2 operator*(const Fp2& other) const
    {
        Fp ac = a * other.a;
        Fp bd = b * other.b;
        Fp ad = a * other.b;
        Fp bc = b * other.a;
        return Fp2(ac + NON_RESIDUE() * bd, ad + bc);
    }

    constexpr Fp2 operator-() const
    {
        return Fp2(-a, -b);
    }

    constexpr bool operator==(const Fp2& other) const { return a == other.a && b == other.b; }
    constexpr bool operator!=(const Fp2& other) const { return !(*this == other); }

    /** Inverse: (a + bx)^{-1} = (a - bx) / (a^2 - 7*b^2)
     *  Returns Zero() if the element or its norm is zero. */
    constexpr Fp2 Inv() const
    {
        if (IsZero()) return Zero();
        Fp denom = a * a - NON_RESIDUE() * (b * b);
        if (denom.IsZero()) return Zero();
        Fp denom_inv = denom.Inv();
        return Fp2(a * denom_inv, (-b) * denom_inv);
    }

    constexpr Fp2 Pow(uint64_t exp) const
    {
        Fp2 result = Fp2::One();
        Fp2 base = *this;
        while (exp > 0) {
            if (exp & 1) {
                result = result * base;
            }
            base = base * base;
            exp >>= 1;
        }
        return result;
    }
};

/**
 * Cubic extension of Goldilocks: Fp3 = Fp[v] / (v^3 - 7), about 2^192 elements.
 *
 * Irreducibility. p - 1 = 2^32 * 3 * 5 * 17 * 257 * 65537, so 3 divides p - 1 and
 * the cubes are the subgroup of index 3 in Fp*. 7^((p-1)/3) mod p =
 * 0xfffffffe00000001, which is not 1, so 7 is not a cube and X^3 - 7 has no root
 * in Fp. A cubic with no root in the field is irreducible over it.
 * (Checked at compile time below.)
 *
 * Elements are (c0, c1, c2) = c0 + c1 v + c2 v^2.
 */
struct Fp3 {
    Fp c0, c1, c2;

    constexpr Fp3() : c0(Fp::Zero()), c1(Fp::Zero()), c2(Fp::Zero()) {}
    constexpr Fp3(Fp a0, Fp a1, Fp a2) : c0(a0), c1(a1), c2(a2) {}
    constexpr explicit Fp3(Fp a0) : c0(a0), c1(Fp::Zero()), c2(Fp::Zero()) {}

    static constexpr unsigned DEGREE = 3;
    static constexpr Fp3 Zero() { return Fp3(); }
    static constexpr Fp3 One() { return Fp3(Fp::One(), Fp::Zero(), Fp::Zero()); }
    /** v^3 = NON_RESIDUE. */
    static constexpr Fp NON_RESIDUE() { return Fp::FromRaw(7); }
    /** omega = 7^((p-1)/3): a primitive cube root of unity in Fp; v^p = omega * v. */
    static constexpr Fp FROBENIUS_OMEGA() { return Fp::FromRaw(0xfffffffe00000001ULL); }

    constexpr const Fp& Coeff(unsigned i) const { return i == 0 ? c0 : (i == 1 ? c1 : c2); }
    constexpr Fp& Coeff(unsigned i) { return i == 0 ? c0 : (i == 1 ? c1 : c2); }

    constexpr bool IsZero() const { return c0.IsZero() && c1.IsZero() && c2.IsZero(); }

    constexpr Fp3 operator+(const Fp3& o) const { return Fp3(c0 + o.c0, c1 + o.c1, c2 + o.c2); }
    constexpr Fp3 operator-(const Fp3& o) const { return Fp3(c0 - o.c0, c1 - o.c1, c2 - o.c2); }
    constexpr Fp3 operator-() const { return Fp3(-c0, -c1, -c2); }

    /** Schoolbook product reduced by v^3 = 7. */
    constexpr Fp3 operator*(const Fp3& o) const
    {
        const Fp w = NON_RESIDUE();
        return Fp3(c0 * o.c0 + w * (c1 * o.c2 + c2 * o.c1),
                   c0 * o.c1 + c1 * o.c0 + w * (c2 * o.c2),
                   c0 * o.c2 + c1 * o.c1 + c2 * o.c0);
    }
    /** Product with a base-field element. */
    constexpr Fp3 MulBase(const Fp& s) const { return Fp3(c0 * s, c1 * s, c2 * s); }

    constexpr bool operator==(const Fp3& o) const { return c0 == o.c0 && c1 == o.c1 && c2 == o.c2; }
    constexpr bool operator!=(const Fp3& o) const { return !(*this == o); }

    /** Norm to Fp: x * x^p * x^(p^2) = c0 t0 + 7 (c2 t1 + c1 t2), with t as in Inv(). */
    constexpr Fp Norm() const
    {
        const Fp w = NON_RESIDUE();
        const Fp t0 = c0 * c0 - w * (c1 * c2);
        const Fp t1 = w * (c2 * c2) - c0 * c1;
        const Fp t2 = c1 * c1 - c0 * c2;
        return c0 * t0 + w * (c2 * t1 + c1 * t2);
    }

    /** Inverse: (t0 + t1 v + t2 v^2) / Norm, where
     *    t0 = c0^2 - 7 c1 c2,  t1 = 7 c2^2 - c0 c1,  t2 = c1^2 - c0 c2.
     *  (c0 + c1 v + c2 v^2)(t0 + t1 v + t2 v^2) has v and v^2 coefficients zero and
     *  constant term Norm. Returns Zero() for the zero element. The norm of a
     *  non-zero element is non-zero because the extension is a field. */
    constexpr Fp3 Inv() const
    {
        if (IsZero()) return Zero();
        const Fp w = NON_RESIDUE();
        const Fp t0 = c0 * c0 - w * (c1 * c2);
        const Fp t1 = w * (c2 * c2) - c0 * c1;
        const Fp t2 = c1 * c1 - c0 * c2;
        const Fp n = c0 * t0 + w * (c2 * t1 + c1 * t2);
        if (n.IsZero()) return Zero();
        const Fp ni = n.Inv();
        return Fp3(t0 * ni, t1 * ni, t2 * ni);
    }

    /** x -> x^p. Fixes Fp and sends v to omega v, v^2 to omega^2 v^2. */
    constexpr Fp3 Frobenius() const
    {
        const Fp om = FROBENIUS_OMEGA();
        return Fp3(c0, c1 * om, c2 * (om * om));
    }

    constexpr Fp3 Pow(uint64_t exp) const
    {
        Fp3 result = One();
        Fp3 base = *this;
        while (exp > 0) {
            if (exp & 1) result = result * base;
            base = base * base;
            exp >>= 1;
        }
        return result;
    }
};

// X^3 - 7 is irreducible over Fp: 7 is not a cube (see the comment on Fp3).
static_assert(Fp::FromRaw(7).Pow((Fp::MODULUS - 1) / 3) == Fp3::FROBENIUS_OMEGA(), "7^((p-1)/3)");
static_assert(!(Fp3::FROBENIUS_OMEGA() == Fp::One()), "7 must not be a cube in Fp");
static_assert((Fp::MODULUS - 1) % 3 == 0, "3 divides p - 1");

} // namespace QSAVE::stark

#endif // BITCOIN_CONSENSUS_QSAVE_STARK_FIELD_H
