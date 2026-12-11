// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/recovery/pool_state.h>

#include <algorithm>
#include <limits>

namespace QSAVE {
namespace recovery {

namespace {

// Key families. Every key of a family has the same length, so bytewise order
// is the order of its fields.
//   'r' || profile_hash(32) || holder(1)            -> u32le height recorded
//   'w' || height(4, BIG endian) || profile_hash(32) -> i64le value that left the pool at that height
constexpr unsigned char KEY_REMOVAL = 'r';
constexpr unsigned char KEY_RELEASED = 'w';

void PutBE32(StateBytes& out, uint32_t v)
{
    for (int i = 3; i >= 0; --i) out.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xff));
}

StateBytes RemovalKey(const uint256& profile_hash, uint8_t holder)
{
    StateBytes k{KEY_REMOVAL};
    k.insert(k.end(), profile_hash.begin(), profile_hash.end());
    k.push_back(holder);
    return k;
}

StateBytes ReleasedKey(uint32_t height, const uint256& profile_hash)
{
    StateBytes k{KEY_RELEASED};
    PutBE32(k, height);
    k.insert(k.end(), profile_hash.begin(), profile_hash.end());
    return k;
}

//! The first key after every key that starts with `prefix`.
StateBytes PrefixEnd(StateBytes prefix)
{
    while (!prefix.empty()) {
        if (prefix.back() != 0xff) {
            ++prefix.back();
            return prefix;
        }
        prefix.pop_back();
    }
    return prefix; // empty: no upper bound exists (not reached: every prefix starts with a letter)
}

std::optional<uint32_t> ReadLE32(const StateBytes& v)
{
    if (v.size() != 4) return std::nullopt;
    return static_cast<uint32_t>(v[0]) | (static_cast<uint32_t>(v[1]) << 8) | (static_cast<uint32_t>(v[2]) << 16) | (static_cast<uint32_t>(v[3]) << 24);
}

StateBytes LE32(uint32_t v)
{
    return {static_cast<unsigned char>(v & 0xff), static_cast<unsigned char>((v >> 8) & 0xff),
            static_cast<unsigned char>((v >> 16) & 0xff), static_cast<unsigned char>((v >> 24) & 0xff)};
}

std::optional<int64_t> ReadLE64(const StateBytes& v)
{
    if (v.size() != 8) return std::nullopt;
    uint64_t u = 0;
    for (int i = 7; i >= 0; --i) u = (u << 8) | v[i];
    return static_cast<int64_t>(u);
}

StateBytes LE64(int64_t value)
{
    StateBytes out;
    const auto u = static_cast<uint64_t>(value);
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<unsigned char>((u >> (8 * i)) & 0xff));
    return out;
}

} // namespace

std::optional<StateBytes> PoolState::Get(const StateBytes& key) const
{
    if (const auto it = m_pending.find(key); it != m_pending.end()) return it->second;
    return m_store.ReadPoolState(key);
}

std::vector<std::pair<StateBytes, StateBytes>> PoolState::Scan(const StateBytes& from, const StateBytes& to) const
{
    std::map<StateBytes, StateBytes> merged;
    for (auto& [k, v] : m_store.ScanPoolState(from, to)) merged.emplace(k, v);
    for (auto it = m_pending.lower_bound(from); it != m_pending.end() && it->first < to; ++it) {
        if (it->second.has_value()) {
            merged[it->first] = *it->second;
        } else {
            merged.erase(it->first);
        }
    }
    return {merged.begin(), merged.end()};
}

std::optional<int32_t> PoolState::RemovalHeight(const uint256& profile_hash, uint8_t holder, int height) const
{
    const std::optional<StateBytes> v = Get(RemovalKey(profile_hash, holder));
    if (!v.has_value()) return std::nullopt;
    const std::optional<uint32_t> recorded = ReadLE32(*v);
    if (!recorded.has_value() || *recorded > static_cast<uint32_t>(std::numeric_limits<int32_t>::max())) return std::nullopt;
    if (height < 0 || static_cast<int64_t>(*recorded) >= static_cast<int64_t>(height)) return std::nullopt;
    return static_cast<int32_t>(*recorded);
}

uint16_t PoolState::RemovalsRecorded(const uint256& profile_hash, int height) const
{
    uint16_t mask = 0;
    for (uint8_t i = 0; i < 16; ++i) {
        if (RemovalHeight(profile_hash, i, height).has_value()) mask |= static_cast<uint16_t>(1u << i);
    }
    return mask;
}

uint16_t PoolState::RemovalsInForce(const uint256& profile_hash, uint32_t effect_delay, int height) const
{
    uint16_t mask = 0;
    for (uint8_t i = 0; i < 16; ++i) {
        const std::optional<int32_t> recorded = RemovalHeight(profile_hash, i, height);
        if (recorded.has_value() && static_cast<int64_t>(*recorded) + effect_delay < static_cast<int64_t>(height)) {
            mask |= static_cast<uint16_t>(1u << i);
        }
    }
    return mask;
}

int64_t PoolState::ReleasedInWindow(const uint256& profile_hash, uint32_t window, int height) const
{
    if (window <= 1 || height <= 0) return 0;
    const int64_t first = std::max<int64_t>(0, static_cast<int64_t>(height) - window + 1);
    StateBytes from{KEY_RELEASED}, to{KEY_RELEASED};
    PutBE32(from, static_cast<uint32_t>(first));
    PutBE32(to, static_cast<uint32_t>(height)); // exclusive: heights below `height`
    int64_t total = 0;
    for (const auto& [key, value] : Scan(from, to)) {
        if (key.size() != 37 || !std::equal(profile_hash.begin(), profile_hash.end(), key.begin() + 5)) continue;
        const std::optional<int64_t> amount = ReadLE64(value);
        if (!amount.has_value() || *amount < 0) continue;
        if (total > std::numeric_limits<int64_t>::max() - *amount) return std::numeric_limits<int64_t>::max();
        total += *amount;
    }
    return total;
}

size_t PoolState::ConnectBlock(const PoolBlockEffects& effects, int height)
{
    if (height < 0) return 0;
    size_t written = 0;
    for (const PoolBlockEffects::Removal& r : effects.removals) {
        if (r.holder >= r.holders || r.holders > 16) continue;
        const StateBytes key = RemovalKey(r.profile_hash, r.holder);
        if (Get(key).has_value()) continue; // already recorded: the earlier record stands
        size_t gone = 1;
        for (uint8_t i = 0; i < r.holders; ++i) {
            if (Get(RemovalKey(r.profile_hash, i)).has_value()) ++gone;
        }
        if (gone > r.holders || static_cast<size_t>(r.holders) - gone < r.min_holders) continue; // the floor
        Put(key, LE32(static_cast<uint32_t>(height)));
        ++written;
    }
    std::map<uint256, int64_t> totals;
    for (const PoolBlockEffects::Released& r : effects.released) {
        if (r.amount <= 0) continue;
        int64_t& t = totals[r.profile_hash];
        t = (t > std::numeric_limits<int64_t>::max() - r.amount) ? std::numeric_limits<int64_t>::max() : t + r.amount;
    }
    for (const auto& [profile_hash, amount] : totals) {
        Put(ReleasedKey(static_cast<uint32_t>(height), profile_hash), LE64(amount));
        ++written;
    }
    return written;
}

size_t PoolState::DisconnectBlock(int height)
{
    if (height < 0) return 0;
    size_t erased = 0;
    // Removals: the family is small (at most 16 entries a profile); read all.
    for (const auto& [key, value] : Scan(StateBytes{KEY_REMOVAL}, PrefixEnd(StateBytes{KEY_REMOVAL}))) {
        const std::optional<uint32_t> recorded = ReadLE32(value);
        if (recorded.has_value() && *recorded == static_cast<uint32_t>(height)) {
            Erase(key);
            ++erased;
        }
    }
    StateBytes prefix{KEY_RELEASED};
    PutBE32(prefix, static_cast<uint32_t>(height));
    for (const auto& [key, value] : Scan(prefix, PrefixEnd(prefix))) {
        Erase(key);
        ++erased;
    }
    return erased;
}

} // namespace recovery
} // namespace QSAVE
