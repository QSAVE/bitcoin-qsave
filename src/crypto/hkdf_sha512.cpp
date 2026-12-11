// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/hkdf_sha512.h>

#include <crypto/hmac_sha512.h>
#include <support/cleanse.h>

#include <cstring>

void HkdfSha512Extract(std::span<const unsigned char> salt, std::span<const unsigned char> ikm,
                       unsigned char prk[HKDF_SHA512_PRK_BYTES])
{
    CHMAC_SHA512 mac{salt.data(), salt.size()};
    mac.Write(ikm.data(), ikm.size()).Finalize(prk);
    memory_cleanse(&mac, sizeof(mac));
}

bool HkdfSha512Expand(std::span<const unsigned char> prk, std::span<const unsigned char> info,
                      std::span<unsigned char> out)
{
    if (out.size() > 255 * size_t{64}) return false;
    unsigned char t[64];
    size_t t_len = 0;
    size_t written = 0;
    unsigned char counter = 1;
    while (written < out.size()) {
        CHMAC_SHA512 mac{prk.data(), prk.size()};
        if (t_len > 0) mac.Write(t, t_len);
        mac.Write(info.data(), info.size());
        mac.Write(&counter, 1);
        mac.Finalize(t);
        memory_cleanse(&mac, sizeof(mac));
        t_len = sizeof(t);
        const size_t take = (out.size() - written < sizeof(t)) ? (out.size() - written) : sizeof(t);
        std::memcpy(out.data() + written, t, take);
        written += take;
        ++counter;
    }
    memory_cleanse(t, sizeof(t));
    return true;
}
