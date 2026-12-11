// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_QSAVE_STARK_NTT_H
#define BITCOIN_CONSENSUS_QSAVE_STARK_NTT_H

#include <consensus/qsave/stark/field.h>

#include <cassert>
#include <cstdint>
#include <vector>

namespace QSAVE::stark {

/**
 * In-place radix-2 Cooley-Tukey NTT (Number Theoretic Transform).
 *
 * Transforms evaluations <-> coefficients over the Goldilocks field.
 * @param vals   Vector of length n (must be power of 2).
 * @param omega  Primitive n-th root of unity.
 */
inline void NTT(std::vector<Fp>& vals, Fp omega)
{
    // QSAVE: use 64-bit counters throughout. With a 32-bit `len`,
    // a domain of n >= 2^31 wraps `len <<= 1` to 0, giving an infinite loop and a
    // div-by-zero in `n / len`. size_t/uint64_t counters make the butterfly
    // terminate for any representable n. The power-of-two precondition is also
    // checked unconditionally (not only under a release-stripped assert).
    const size_t n = vals.size();
    assert(n > 0 && (n & (n - 1)) == 0);
    if (n <= 1 || (n & (n - 1)) != 0) return; // not a usable NTT domain; no-op

    // Bit-reversal permutation
    for (size_t i = 1, j = 0; i < n; i++) {
        size_t bit = n >> 1;
        while (j & bit) {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if (i < j) {
            std::swap(vals[i], vals[j]);
        }
    }

    // Butterfly stages
    for (size_t len = 2; len <= n; len <<= 1) {
        Fp w = omega.Pow(n / len);  // len-th root of unity
        for (size_t i = 0; i < n; i += len) {
            Fp wj = Fp::One();
            for (size_t j = 0; j < len / 2; j++) {
                Fp u = vals[i + j];
                Fp v = vals[i + j + len / 2] * wj;
                vals[i + j] = u + v;
                vals[i + j + len / 2] = u - v;
                wj = wj * w;
            }
        }
    }
}

/**
 * Inverse NTT: coefficients -> evaluations, or evaluations -> coefficients.
 * INTT = NTT with omega^{-1}, then multiply all elements by n^{-1}.
 */
inline void INTT(std::vector<Fp>& vals, Fp omega)
{
    Fp omega_inv = omega.Inv();
    NTT(vals, omega_inv);

    const size_t n = vals.size();
    if (n == 0) return;
    Fp n_inv = Fp(static_cast<uint64_t>(n)).Inv();
    for (size_t i = 0; i < n; i++) {
        vals[i] = vals[i] * n_inv;
    }
}

/**
 * Evaluate a polynomial (in coefficient form) on a coset domain.
 *
 * Given coefficients c[0..n-1] representing p(x) = sum c[i]*x^i,
 * evaluates p on the coset {shift * omega_D^j : j = 0..domain_size-1}
 * where omega_D is the domain_size-th root of unity.
 *
 * This is done by: multiply c[i] by shift^i, then NTT of size domain_size.
 * If domain_size > coeffs.size(), the polynomial is padded with zeros.
 *
 * @param coeffs      Polynomial coefficients.
 * @param domain_size Size of the evaluation domain (power of 2).
 * @param coset_shift Generator of the coset.
 * @return            Evaluations on the coset domain.
 */
inline std::vector<Fp> EvaluateOnCoset(const std::vector<Fp>& coeffs,
                                        uint32_t domain_size, Fp coset_shift)
{
    assert(domain_size > 0 && (domain_size & (domain_size - 1)) == 0);

    std::vector<Fp> vals(domain_size, Fp::Zero());

    // Copy coefficients and multiply by shift^i
    Fp shift_pow = Fp::One();
    for (size_t i = 0; i < coeffs.size() && i < domain_size; i++) {
        vals[i] = coeffs[i] * shift_pow;
        shift_pow = shift_pow * coset_shift;
    }

    // Forward NTT
    Fp omega = Fp::RootOfUnity(domain_size);
    NTT(vals, omega);

    return vals;
}

} // namespace QSAVE::stark

#endif // BITCOIN_CONSENSUS_QSAVE_STARK_NTT_H
