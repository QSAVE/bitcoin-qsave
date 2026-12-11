// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_QSAVE_STARK_MERKLE_H
#define BITCOIN_CONSENSUS_QSAVE_STARK_MERKLE_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/poseidon.h>
#include <consensus/qsave/stark/stark_common.h>

#include <cassert>
#include <cstdint>
#include <vector>

namespace QSAVE::stark {

/**
 * Poseidon-based Merkle tree for STARK commitments.
 *
 * Layout (1-indexed, like a segment tree):
 *   nodes[1]           = root
 *   nodes[num_leaves+i] = leaf i  (for i in [0, num_leaves))
 *   Parent of nodes[k] = nodes[k/2]
 *   Children of nodes[k] = nodes[2k], nodes[2k+1]
 */
struct MerkleTree {
    std::vector<std::array<Fp, POSEIDON_CAPACITY>> nodes;
    uint32_t num_leaves;

    /**
     * Build a Merkle tree from leaf digests.
     * @param leaves  Vector of leaf digests (size must be power of 2).
     */
    static MerkleTree Build(const std::vector<std::array<Fp, POSEIDON_CAPACITY>>& leaves)
    {
        MerkleTree tree;
        tree.num_leaves = static_cast<uint32_t>(leaves.size());
        assert(tree.num_leaves > 0 && (tree.num_leaves & (tree.num_leaves - 1)) == 0);
        // Also guard in release (asserts are NDEBUG-stripped) — a 0 or
        // non-power-of-2 leaf count would underflow the `num_leaves - 1` loop bound
        // below into an OOB write. Return an empty tree deterministically instead.
        if (tree.num_leaves == 0 || (tree.num_leaves & (tree.num_leaves - 1)) != 0) {
            tree.num_leaves = 0;
            return tree;
        }

        tree.nodes.resize(2 * tree.num_leaves);

        // Set leaves (stored in second half: indices [num_leaves, 2*num_leaves))
        for (uint32_t i = 0; i < tree.num_leaves; i++) {
            tree.nodes[tree.num_leaves + i] = leaves[i];
        }

        // Build internal nodes bottom-up
        for (uint32_t i = tree.num_leaves - 1; i >= 1; i--) {
            tree.nodes[i] = PoseidonMerkleHash(tree.nodes[2 * i], tree.nodes[2 * i + 1]);
        }

        return tree;
    }

    /** Get the Merkle root. */
    std::array<Fp, POSEIDON_CAPACITY> Root() const
    {
        return nodes[1];
    }

    /**
     * Get the authentication path for the leaf at the given index.
     * The path contains the sibling digests from leaf to root (excluding root).
     */
    MerklePath GetPath(uint32_t index) const
    {
        assert(index < num_leaves);
        MerklePath path;
        if (index >= num_leaves) return path; // release-safe (no OOB read)

        uint32_t pos = num_leaves + index;
        while (pos > 1) {
            uint32_t sibling = pos ^ 1;
            path.siblings.push_back(nodes[sibling]);
            pos >>= 1;
        }

        return path;
    }
};

} // namespace QSAVE::stark

#endif // BITCOIN_CONSENSUS_QSAVE_STARK_MERKLE_H
