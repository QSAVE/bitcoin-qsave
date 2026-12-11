// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: out-of-line storage for the process-wide, fail-closed verifier
// registry. The registry maps verifier_id -> IQSAVEVerifier* and
// returns nullptr for any unregistered id, so an unresolved verifier_id is
// fatal (qsave-unknown-profile-value) on every non-regtest chain. Verifiers are
// caller-owned (typically static singletons) and must outlive the registry's
// use; re-registering the same id replaces the prior pointer.

#include <consensus/qsave/verifier_iface.h>

#include <uint256.h>

#include <map>

namespace QSAVE {

namespace {

//! Concrete process-wide registry. A flat map keyed by verifier_id is fine: the
//! number of registered verifiers is tiny. Lookups are pure and deterministic.
//!
//! THREADING CONTRACT: the map is populated ONLY during
//! single-threaded startup (AppInitMain / chain-params selection / unit-test
//! setup, before any block-connection or mempool thread runs) and is treated as
//! IMMUTABLE thereafter. GetQSAVEVerifier() then performs lock-free concurrent
//! reads from multiple validation threads, which is safe precisely because no
//! writer runs concurrently. There is intentionally no mutex (it would add lock
//! overhead to the consensus hot path). Callers MUST NOT call Register() after
//! startup; doing so is a data race.
class QSAVEVerifierRegistry final : public IQSAVEVerifierRegistry
{
public:
    const IQSAVEVerifier* GetQSAVEVerifier(const uint256& verifier_id) const override
    {
        // Read-only, lock-free; safe only under the startup-only-write contract.
        const auto it = m_verifiers.find(verifier_id);
        if (it == m_verifiers.end()) {
            // Fail closed: unknown id resolves to no verifier.
            return nullptr;
        }
        return it->second;
    }

    void Register(const uint256& verifier_id, const IQSAVEVerifier* verifier)
    {
        // STARTUP-ONLY (see the threading contract above). Re-registering an id
        // replaces it.
        m_verifiers[verifier_id] = verifier;
    }

private:
    std::map<uint256, const IQSAVEVerifier*> m_verifiers;
};

//! The single global registry instance. Function-local static for deterministic
//! construction on first use (avoids static-init-order issues with the chain
//! params / profile loader that touch the registry during startup).
QSAVEVerifierRegistry& GlobalRegistry()
{
    static QSAVEVerifierRegistry registry;
    return registry;
}

} // namespace

IQSAVEVerifierRegistry& GetGlobalQSAVEVerifierRegistry()
{
    return GlobalRegistry();
}

void RegisterQSAVEVerifier(const uint256& verifier_id, const IQSAVEVerifier* verifier)
{
    GlobalRegistry().Register(verifier_id, verifier);
}

const IQSAVEVerifier* GetQSAVEVerifier(const uint256& verifier_id)
{
    return GetGlobalQSAVEVerifierRegistry().GetQSAVEVerifier(verifier_id);
}

} // namespace QSAVE
