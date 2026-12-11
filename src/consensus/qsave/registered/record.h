// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the on-chain QD4 record as the node sees it when it is mined (QD4
// sections 12 and 16, steps 1 and 2). A record hides the script, the key and
// the source proof, so structure is all that can be checked at this point.

#ifndef BITCOIN_CONSENSUS_QSAVE_REGISTERED_RECORD_H
#define BITCOIN_CONSENSUS_QSAVE_REGISTERED_RECORD_H

#include <consensus/qsave/registered/registry.h>
#include <script/script.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <span>

namespace QSAVE::registered {

inline constexpr size_t RECORD_BYTES_PRIVATE = 68;   //!< formats 0x41 and 0x42
inline constexpr size_t RECORD_BYTES_CHECKABLE = 80; //!< format 0x43
inline constexpr size_t ADDRESS_TAG_BYTES = 12;

using AddressTag = std::array<unsigned char, ADDRESS_TAG_BYTES>;

//! The address tag of a script (the QD4 record format):
//! first12(TH("QD4/v1/address-tag", byte(network_id) || script_pub_key)).
AddressTag ComputeAddressTag(uint8_t network_id, std::span<const unsigned char> script_pub_key);

//! The fields of a structurally valid record.
struct RecordView {
    uint8_t format_id{0};
    uint8_t network_id{0};
    uint8_t authority_profile{0};
    uint8_t source_profile_id{0};
    std::array<unsigned char, 16> header_core{}; //!< bytes 0..15
    uint256 commitment_root;                     //!< bytes 16..47
    bool has_address_tag{false};
    AddressTag address_tag{};                    //!< bytes 68..79 of format 0x43
};

//! record_id = TH("QD4/v1/record", record_bytes) (the QD4 record format).
uint256 RecordId(std::span<const unsigned char> record);

//! If `script` is exactly OP_RETURN followed by one minimally encoded push of
//! 68 or 80 bytes and nothing else, set `payload` to the pushed bytes. A script
//! with any other shape (another opcode, a second push, a non-minimal push
//! opcode, a different length) is not a record carrier.
bool ExtractRecordPayload(const CScript& script, std::span<const unsigned char>& payload);

//! Steps 1 and 2 of verifying a QD4 record, against a registry: length, magic "QD4",
//! version 0x01, a format whose length this is, the registry's network id, an
//! authority profile the registry has an entry for, a format and a source
//! profile that entry accepts, and the checksum.
bool CheckRecordStructure(std::span<const unsigned char> record, const Registry& registry, RecordView& out);

} // namespace QSAVE::registered

#endif // BITCOIN_CONSENSUS_QSAVE_REGISTERED_RECORD_H
