// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: where a spend's registered-route factor travels is not decided.
// The consensus rule is therefore written against this
// interface, and no carrier is built. A carrier answers one question: for this
// transaction and this input, what are the factor bytes, if any.

#ifndef BITCOIN_CONSENSUS_QSAVE_REGISTERED_FACTOR_CARRIER_H
#define BITCOIN_CONSENSUS_QSAVE_REGISTERED_FACTOR_CARRIER_H

#include <primitives/transaction.h>

#include <optional>
#include <vector>

namespace QSAVE::registered {

class FactorCarrier
{
public:
    virtual ~FactorCarrier() = default;
    //! The factor bytes carried for input `input_index` of `tx`, or nullopt if
    //! the transaction carries none for that input. Must be a pure function of
    //! the transaction (and, for a paired carrier, of the block it is in).
    virtual std::optional<std::vector<unsigned char>> FactorBytes(const CTransaction& tx, unsigned int input_index) const = 0;
};

} // namespace QSAVE::registered

#endif // BITCOIN_CONSENSUS_QSAVE_REGISTERED_FACTOR_CARRIER_H
