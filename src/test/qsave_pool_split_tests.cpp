// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: a release on evidence that divides ONE recovery output between two
// or more claimants (a version 4 claim certificate, needed for two Lightning channel
// partners whose funding output is in recovery).
//
// What is checked here, with real signatures (SLH-DSA-SHA2-128s is a test
// choice): the division is the keyholders' own figures and nothing is
// rounded, so input = destinations + reserve + fee to the satoshi at every
// step; the delay, the veto under option C, the completion and the rate limit
// work as for one destination; the owner's factor still beats a pending
// release; and a release to one destination is what it was, byte for byte.
// PROVISIONAL: the ceiling of eight destinations and the rule that the LAST
// destination pays the fee of a veto that lapses are choices of this build.

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

using namespace qsave_pool_test;

namespace {

struct PoolSplitSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    PoolSplitSetup() : BasicTestingSetup(ChainType::REGTEST) { ResetPoolState(); }
};

constexpr int R = 150 + 18; // entry height 150, class-3 challenge period 18: the release height
constexpr uint32_t DELAY_PRIMARY = 6;
constexpr uint32_t DELAY_BACKUP = 20;
constexpr uint32_t CONFIRM = 10;
constexpr CAmount COIN_VALUE = 10'000'000;
constexpr CAmount RESERVE = 1'000'000;   // 10% (evidence class 3)
constexpr CAmount RELEASE_FEE = 1'000;
constexpr CAmount COMPLETION_FEE = 500;
constexpr CAmount CLAIMANT = COIN_VALUE - RESERVE - RELEASE_FEE;        // 8,999,000
constexpr CAmount TO_DESTINATIONS = CLAIMANT - COMPLETION_FEE;          // 8,998,500
constexpr CAmount SIXTY = 5'399'100;
constexpr CAmount FORTY = 3'599'400;
static_assert(SIXTY + FORTY == TO_DESTINATIONS);

int g_refused = 0;
void Expect(const std::string& got, const char* want, const std::string& what, const std::string& debug = "", const char* want_debug = nullptr)
{
    ++g_refused;
    BOOST_CHECK_MESSAGE(got == want, what << ": got \"" << got << "\", expected \"" << want << "\"");
    if (want_debug != nullptr) BOOST_CHECK_MESSAGE(debug == want_debug, what << ": debug \"" << debug << "\", expected \"" << want_debug << "\"");
}

CScript Dest(uint8_t fill) { return CScript() << OP_0 << Bytes(20, fill); }
const CScript ALICE = Dest(0xA1);
const CScript BOB = Dest(0xB2);
const CScript CAROL = Dest(0xC3);

//! The control structure a shipping profile takes:
//! the confirmed veto and owner beats pending.
TestPool ShippingControl()
{
    TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
    pool.control.veto_fix = VetoFix::LAPSE_UNLESS_CONFIRMED;
    pool.control.veto_confirm_blocks = CONFIRM;
    pool.control.owner_beats_pending = 1;
    return pool;
}

//! A release at a level with a delay: the pending output holds CLAIMANT and
//! the reserve; the destinations are to receive TO_DESTINATIONS between them.
ReleaseSpec SplitSpec(std::vector<std::pair<CAmount, CScript>> destinations)
{
    ReleaseSpec spec;
    spec.reserve_amount = RESERVE;
    spec.claimant_amount = CLAIMANT;
    spec.destinations = std::move(destinations);
    return spec;
}

CAmount SumOut(const CMutableTransaction& tx)
{
    CAmount sum = 0;
    for (const CTxOut& o : tx.vout) sum += o.nValue;
    return sum;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_pool_split_tests, PoolSplitSetup)

// Two claimants, 60/40, from one recovery output, at a level with a delay:
// the release makes one pending output; after the delay anyone completes it
// and each claimant is paid exactly the keyholders' figure.
BOOST_AUTO_TEST_CASE(two_claimants_sixty_forty)
{
    const TestPool pool = ShippingControl();
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const HeldCoin coin = MakeHeldCoin(profile, 1, COIN_VALUE);
    const std::vector<std::pair<CAmount, CScript>> list{{SIXTY, ALICE}, {FORTY, BOB}};

    const BuiltRelease release = BuildRelease(profile, pool, coin, SplitSpec(list));
    BOOST_CHECK_EQUAL(release.cert.certificate_version, 4);
    std::string debug;
    BOOST_REQUIRE_MESSAGE(RunPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
    BOOST_CHECK(ScriptsAccept(release.tx, {Spent(coin)}));
    // One pending output holds the claimants' part and the reserve; the fee is the rest.
    BOOST_CHECK_EQUAL(release.tx.vout[0].nValue, CLAIMANT + RESERVE);
    BOOST_CHECK_EQUAL(COIN_VALUE - SumOut(release.tx), RELEASE_FEE);
    // The pending state is the list form: first byte 04, same length as 01.
    const Bytes state = EncodeTemplateState(release.first_output_meta);
    BOOST_CHECK_EQUAL(state.size(), TEMPLATE_STATE_BYTES_PENDING);
    BOOST_CHECK_EQUAL(state[0], TEMPLATE_STATE_PENDING_LIST);
    BOOST_CHECK(release.first_output_meta.state.destination_list);
    BOOST_CHECK_EQUAL(release.first_output_meta.state.destination_amount, TO_DESTINATIONS);
    const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
    const std::optional<RecoveryScriptMetadata> parsed = ParseRecoveryWitnessScript(ScriptBytes(pending.witness_script), rec);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK(parsed->kind == TemplateKind::PENDING && parsed->state.destination_list);

    const int C = R + DELAY_PRIMARY;
    const CMutableTransaction done = BuildListCompletion(profile, pending, list);
    Expect(RunPool(profile, done, {Spent(pending)}, C - 1), errors::QSAVE_RELEASE_TIMELOCK, "completion one block early");
    BOOST_REQUIRE_MESSAGE(RunPool(profile, done, {Spent(pending)}, C, &debug) == "", debug);
    BOOST_CHECK(ScriptsAccept(done, {Spent(pending)}));
    BOOST_CHECK_EQUAL(done.vout.size(), 3U);
    BOOST_CHECK(done.vout[0] == CTxOut(SIXTY, ALICE));
    BOOST_CHECK(done.vout[1] == CTxOut(FORTY, BOB));
    BOOST_CHECK_EQUAL(done.vout[2].nValue, RESERVE);
    // Nothing made, nothing lost: the coin is the two payments, the reserve and the two fees.
    BOOST_CHECK_EQUAL(pending.txout.nValue - SumOut(done), COMPLETION_FEE);
    BOOST_CHECK_EQUAL(SIXTY + FORTY + RESERVE + RELEASE_FEE + COMPLETION_FEE, COIN_VALUE);

    // Whoever completes the release cannot change the division.
    const auto completion = [&](std::vector<std::pair<CAmount, CScript>> d) { return BuildListCompletion(profile, pending, d); };
    const char* const BAD = errors::QSAVE_PENDING_OUTPUT_INVALID;
    Expect(RunPool(profile, completion({{FORTY, BOB}, {SIXTY, ALICE}}), {Spent(pending)}, C), BAD, "the two destinations in the other order");
    Expect(RunPool(profile, completion({{FORTY, ALICE}, {SIXTY, BOB}}), {Spent(pending)}, C), BAD, "the two amounts exchanged");
    Expect(RunPool(profile, completion({{SIXTY + 1, ALICE}, {FORTY - 1, BOB}}), {Spent(pending)}, C), BAD, "one satoshi moved from the second to the first");
    Expect(RunPool(profile, completion({{SIXTY - 1, ALICE}, {FORTY + 1, BOB}}), {Spent(pending)}, C), BAD, "one satoshi moved from the first to the second");
    Expect(RunPool(profile, completion({{SIXTY, ALICE}, {FORTY - 1, BOB}}), {Spent(pending)}, C), BAD, "one satoshi left to the fee");
    Expect(RunPool(profile, completion({{SIXTY, ALICE}, {FORTY + 1, BOB}}), {Spent(pending)}, C), BAD, "one satoshi more than was signed");
    Expect(RunPool(profile, completion({{SIXTY, ALICE}, {FORTY, CAROL}}), {Spent(pending)}, C), BAD, "the second share paid to somebody else");
    Expect(RunPool(profile, completion({{SIXTY, ALICE}, {FORTY - 1000, BOB}, {1000, CAROL}}), {Spent(pending)}, C), BAD, "a third destination added");
    Expect(RunPool(profile, completion({{TO_DESTINATIONS, ALICE}}), {Spent(pending)}, C), BAD, "everything to the first destination");
    {
        // As a single-destination completion: the whole amount to one script, then the reserve.
        const CMutableTransaction single = BuildCompletion(profile, {pending}, {ALICE});
        Expect(RunPool(profile, single, {Spent(pending)}, C), BAD, "completed as if it had one destination");
        CMutableTransaction no_reserve = done;
        no_reserve.vout.pop_back();
        Expect(RunPool(profile, no_reserve, {Spent(pending)}, C), BAD, "the reserve output left out");
    }
    // The same pending script with the single-destination state byte is another output.
    {
        RecoveryScriptMetadata single_meta = release.first_output_meta;
        single_meta.state.destination_list = false;
        BOOST_CHECK(BuildRecoveryWitnessScript(single_meta, rec) != pending.witness_script);
    }
    BOOST_CHECK(g_refused >= 11);
}

// Three claimants: at a level with a delay, and at a level that pays at once
// (the draft structure), where the release itself pays each destination and
// then the reserve.
BOOST_AUTO_TEST_CASE(three_claimants)
{
    const CAmount a = 4'000'000, b = 3'000'000, c = TO_DESTINATIONS - a - b; // 1,998,500
    const std::vector<std::pair<CAmount, CScript>> list{{a, ALICE}, {b, BOB}, {c, CAROL}};
    std::string debug;
    {
        const TestPool pool = ShippingControl();
        const QSAVEProductionProfile profile = ProfileFor(pool);
        const HeldCoin coin = MakeHeldCoin(profile, 2, COIN_VALUE);
        const BuiltRelease release = BuildRelease(profile, pool, coin, SplitSpec(list));
        BOOST_REQUIRE_MESSAGE(RunPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
        const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
        const CMutableTransaction done = BuildListCompletion(profile, pending, list);
        BOOST_REQUIRE_MESSAGE(RunPool(profile, done, {Spent(pending)}, R + DELAY_PRIMARY, &debug) == "", debug);
        BOOST_CHECK_EQUAL(done.vout.size(), 4U);
        BOOST_CHECK_EQUAL(a + b + c + RESERVE + RELEASE_FEE + COMPLETION_FEE, COIN_VALUE);
        BOOST_CHECK_EQUAL(pending.txout.nValue - SumOut(done), COMPLETION_FEE);
        Expect(RunPool(profile, BuildListCompletion(profile, pending, {{a, ALICE}, {c, CAROL}, {b, BOB}}), {Spent(pending)}, R + DELAY_PRIMARY),
               errors::QSAVE_PENDING_OUTPUT_INVALID, "three destinations, the last two exchanged");
        Expect(RunPool(profile, BuildListCompletion(profile, pending, {{a, ALICE}, {b + c, BOB}}), {Spent(pending)}, R + DELAY_PRIMARY),
               errors::QSAVE_PENDING_OUTPUT_INVALID, "three destinations completed as two");
    }
    {
        // Paid at once. There is no completion and no completion fee.
        const TestPool pool = DraftStructure();
        const QSAVEProductionProfile profile = ProfileFor(pool);
        const HeldCoin coin = MakeHeldCoin(profile, 3, COIN_VALUE);
        const CAmount fee = 3'000; // six signatures
        const CAmount total = COIN_VALUE - RESERVE - fee;
        const CAmount c2 = total - a - b;
        const std::vector<std::pair<CAmount, CScript>> now{{a, ALICE}, {b, BOB}, {c2, CAROL}};
        ReleaseSpec spec;
        spec.reserve_amount = RESERVE;
        spec.claimant_amount = total;
        spec.destinations = now;
        const BuiltRelease release = BuildRelease(profile, pool, coin, spec);
        BOOST_REQUIRE_MESSAGE(RunPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
        BOOST_CHECK(ScriptsAccept(release.tx, {Spent(coin)}));
        BOOST_CHECK(release.tx.vout[0] == CTxOut(a, ALICE));
        BOOST_CHECK(release.tx.vout[1] == CTxOut(b, BOB));
        BOOST_CHECK(release.tx.vout[2] == CTxOut(c2, CAROL));
        BOOST_CHECK_EQUAL(release.tx.vout[3].nValue, RESERVE);
        BOOST_CHECK(release.tx.vout[3].scriptPubKey == RecoveryScriptPubKey(BuildRecoveryWitnessScript(release.reserve_meta, *profile.recovery)));
        BOOST_CHECK_EQUAL(COIN_VALUE - SumOut(release.tx), fee);
        BOOST_CHECK_EQUAL(a + b + c2 + RESERVE + fee, COIN_VALUE);

        // The outputs must be the list, in its order, to the satoshi. Each of
        // these keeps every signature valid for the certificate it carries
        // and changes an output after the Profile S signatures were made.
        const auto changed = [&](std::function<void(CMutableTransaction&)> f) {
            ReleaseSpec s = spec;
            s.after_pq = std::move(f);
            return BuildRelease(profile, pool, coin, s).tx;
        };
        const char* const BAD = errors::QSAVE_CLAIM_CERTIFICATE_INVALID;
        Expect(RunPool(profile, changed([](CMutableTransaction& t) { std::swap(t.vout[0], t.vout[1]); }), {Spent(coin)}, R), BAD, "paid at once: two outputs exchanged");
        Expect(RunPool(profile, changed([](CMutableTransaction& t) { t.vout[0].nValue += 1; t.vout[2].nValue -= 1; }), {Spent(coin)}, R), BAD, "paid at once: one satoshi moved between outputs");
        Expect(RunPool(profile, changed([](CMutableTransaction& t) { t.vout[2].nValue -= 1; }), {Spent(coin)}, R), BAD, "paid at once: one satoshi left to the fee");
        Expect(RunPool(profile, changed([&](CMutableTransaction& t) { t.vout[2].scriptPubKey = Dest(0xEE); }), {Spent(coin)}, R), BAD, "paid at once: the third share to somebody else");
        Expect(RunPool(profile, changed([](CMutableTransaction& t) { t.vout[3].nValue -= 1; }), {Spent(coin)}, R), errors::QSAVE_PENDING_OUTPUT_INVALID, "paid at once: one satoshi out of the reserve");
        // The certificate's amounts must add up: claimant_amount is the sum.
        ReleaseSpec more = spec;
        more.claimant_amount = total + 1;
        more.destination_amount = total;
        Expect(RunPool(profile, BuildRelease(profile, pool, coin, more).tx, {Spent(coin)}, R), BAD, "paid at once: claimant amount above the sum");
    }
}

// What a destination list must be.
BOOST_AUTO_TEST_CASE(list_rules)
{
    const TestPool pool = ShippingControl();
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const HeldCoin coin = MakeHeldCoin(profile, 4, COIN_VALUE);
    const char* const BAD = errors::QSAVE_CLAIM_CERTIFICATE_INVALID;
    std::string debug;
    const auto run = [&](std::vector<std::pair<CAmount, CScript>> d, CAmount destination_amount = TO_DESTINATIONS) {
        ReleaseSpec spec = SplitSpec(std::move(d));
        spec.destination_amount = destination_amount;
        return RunPool(profile, BuildRelease(profile, pool, coin, spec).tx, {Spent(coin)}, R, &debug);
    };
    BOOST_REQUIRE_MESSAGE(run({{SIXTY, ALICE}, {FORTY, BOB}}) == "", debug);

    Expect(run({{SIXTY, ALICE}, {FORTY + 1, BOB}}), BAD, "a list that sums one satoshi high", debug, "destination list sum");
    Expect(run({{SIXTY, ALICE}, {FORTY - 1, BOB}}), BAD, "a list that sums one satoshi low", debug, "destination list sum");
    Expect(run({{SIXTY, ALICE}, {FORTY, BOB}}, TO_DESTINATIONS - 1), BAD, "destination_amount below the list's sum", debug, "destination list sum");
    Expect(run({{COIN_VALUE, ALICE}, {COIN_VALUE, BOB}}), BAD, "a list that sums to more than the coin", debug, "destination list sum");
    Expect(run({{SIXTY, ALICE}, {FORTY, ALICE}}), BAD, "a destination listed twice", debug, "a destination listed twice");
    Expect(run({{SIXTY, ALICE}, {FORTY - 200'000, BOB}, {200'000, ALICE}}), BAD, "a destination listed twice, not adjacent", debug, "a destination listed twice");
    Expect(run({{TO_DESTINATIONS, ALICE}, {0, BOB}}), BAD, "a destination of zero value", debug, "a destination that receives nothing");
    Expect(run({{0, ALICE}, {TO_DESTINATIONS, BOB}}), BAD, "a first destination of zero value", debug, "a destination that receives nothing");
    Expect(run({{TO_DESTINATIONS + 5, ALICE}, {-5, BOB}}), BAD, "a destination of negative value", debug, "a destination that receives nothing");
    // A list of one, or of none, is not a version 4 certificate; nine is over the ceiling.
    Expect(run({{TO_DESTINATIONS, ALICE}}), errors::MALFORMED_QSAVE_RECOVERY_RECORD, "a list of one destination");
    {
        std::vector<std::pair<CAmount, CScript>> nine;
        for (uint8_t i = 0; i < 9; ++i) nine.emplace_back(i == 8 ? TO_DESTINATIONS - 8 * 500'000 : 500'000, Dest(0x10 + i));
        Expect(run(nine), errors::MALFORMED_QSAVE_RECOVERY_RECORD, "nine destinations");
        nine.pop_back();
        nine.back().first = TO_DESTINATIONS - 7 * 500'000;
        BOOST_CHECK_MESSAGE(run(nine) == "", "eight destinations: " << debug);
    }
    // Each destination is held to the destination-shape rule.
    Expect(run({{SIXTY, ALICE}, {FORTY, CScript() << OP_RETURN << Bytes(4, 0x01)}}), errors::QSAVE_RELEASE_DESTINATION_INVALID, "a destination nobody can spend");
    Expect(run({{SIXTY, coin.txout.scriptPubKey}, {FORTY, BOB}}), errors::QSAVE_RELEASE_DESTINATION_INVALID, "a destination that is a recovery output (no disclosure)");
    Expect(run({{SIXTY, ALICE}, {FORTY, CScript() << OP_TRUE}}), errors::QSAVE_RELEASE_DESTINATION_INVALID, "a destination anyone can spend");

    // Under option C the last destination pays the fee of a veto that lapses,
    // so it must receive more than the largest fee a veto may take.
    const CAmount cap = rec.maximum_recovery_absolute_fee;
    Expect(run({{TO_DESTINATIONS - cap, ALICE}, {cap, BOB}}), BAD, "a last destination a veto's fee could take whole", debug,
           "the last destination must receive more than the largest fee a veto may take");
    BOOST_CHECK_MESSAGE(run({{TO_DESTINATIONS - cap - 1, ALICE}, {cap + 1, BOB}}) == "", debug);
    BOOST_CHECK_MESSAGE(run({{cap, BOB}, {TO_DESTINATIONS - cap, ALICE}}) == "", "the small share listed first: " << debug);
    {
        // Without the lapse rule a veto returns the whole coin and takes nothing from a destination.
        TestPool plain = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
        const QSAVEProductionProfile p2 = ProfileFor(plain);
        const HeldCoin c2 = MakeHeldCoin(p2, 5, COIN_VALUE);
        ReleaseSpec spec = SplitSpec({{TO_DESTINATIONS - 1, ALICE}, {1, BOB}});
        BOOST_CHECK_MESSAGE(RunPool(p2, BuildRelease(p2, plain, c2, spec).tx, {Spent(c2)}, R, &debug) == "", debug);
    }

    // The record itself.
    {
        ClaimCertificate cert = BuildRelease(profile, pool, coin, SplitSpec({{SIXTY, ALICE}, {FORTY, BOB}})).cert;
        const Bytes enc = EncodeClaimCertificate(cert);
        const std::optional<ClaimCertificate> dec = DecodeClaimCertificate(enc);
        BOOST_REQUIRE(dec.has_value());
        BOOST_CHECK(EncodeClaimCertificate(*dec) == enc);
        BOOST_CHECK_EQUAL(dec->destinations.size(), 2U);
        BOOST_CHECK(dec->claimant_script.empty());
        for (size_t cut = 0; cut < enc.size(); ++cut) {
            BOOST_CHECK_MESSAGE(!DecodeClaimCertificate(Bytes(enc.begin(), enc.begin() + cut)).has_value(), "a certificate cut at " << cut << " decodes");
        }
        Bytes longer = enc;
        longer.push_back(0);
        BOOST_CHECK(!DecodeClaimCertificate(longer).has_value());
        // The version is signed: the same fields as version 3 are another binding.
        ClaimCertificate v3 = cert;
        v3.certificate_version = 3;
        v3.destinations.clear();
        v3.claimant_script = ScriptBytes(ALICE);
        BOOST_CHECK(ClaimCertificateBinding(v3) != ClaimCertificateBinding(cert));
        // A version 3 certificate does not carry a list, whatever the struct holds.
        ClaimCertificate v3_with = v3;
        v3_with.destinations = cert.destinations;
        BOOST_CHECK(EncodeClaimCertificate(v3_with) == EncodeClaimCertificate(v3));
    }
    // The list hash: the count and every script are in it, and every amount but the last.
    {
        const std::vector<CTxOut> two{CTxOut(SIXTY, ALICE), CTxOut(FORTY, BOB)};
        const uint256 h = ComputeDestinationListHash(two);
        BOOST_CHECK(ComputeDestinationListHash(std::vector<CTxOut>{CTxOut(SIXTY, ALICE), CTxOut(FORTY - 7, BOB)}) == h);
        BOOST_CHECK(ComputeDestinationListHash(std::vector<CTxOut>{CTxOut(SIXTY - 7, ALICE), CTxOut(FORTY, BOB)}) != h);
        BOOST_CHECK(ComputeDestinationListHash(std::vector<CTxOut>{CTxOut(SIXTY, BOB), CTxOut(FORTY, ALICE)}) != h);
        BOOST_CHECK(ComputeDestinationListHash(std::vector<CTxOut>{CTxOut(SIXTY, ALICE), CTxOut(FORTY, BOB), CTxOut(1, CAROL)}) != h);
    }
}

// Option C with a destination list: a veto confirmed by a second holder sends
// the coin back to its recovery output; a veto nobody confirms lapses and the
// release completes, the last destination having paid that veto's fee.
BOOST_AUTO_TEST_CASE(vetoed_and_lapsed)
{
    const TestPool pool = ShippingControl();
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const std::vector<std::pair<CAmount, CScript>> list{{SIXTY, ALICE}, {FORTY, BOB}};
    constexpr CAmount VETO_FEE = 300;
    std::string debug;
    for (const bool confirmed : {true, false}) {
        const HeldCoin coin = MakeHeldCoin(profile, confirmed ? 6 : 7, COIN_VALUE);
        const BuiltRelease release = BuildRelease(profile, pool, coin, SplitSpec(list));
        BOOST_REQUIRE_MESSAGE(RunPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
        const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
        const int V = R + 1;
        VetoSpec first;
        first.holder = 0;
        first.fee_per_input = VETO_FEE;
        const BuiltVeto veto = BuildVeto(profile, pool, {pending}, first);
        BOOST_REQUIRE_MESSAGE(RunPool(profile, veto.tx, {Spent(pending)}, V, &debug) == "", debug);
        BOOST_CHECK(ScriptsAccept(veto.tx, {Spent(pending)}));
        // The vetoed output is the list form (05) and holds the sum less the veto's fee.
        const Bytes state = EncodeTemplateState(veto.output_meta[0]);
        BOOST_CHECK_EQUAL(state.size(), TEMPLATE_STATE_BYTES_VETOED);
        BOOST_CHECK_EQUAL(state[0], TEMPLATE_STATE_VETOED_LIST);
        BOOST_CHECK_EQUAL(veto.output_meta[0].state.destination_amount, TO_DESTINATIONS - VETO_FEE);
        BOOST_CHECK(veto.output_meta[0].state.destination_hash == release.first_output_meta.state.destination_hash);
        const TemplateCoin vetoed = CoinFromOutput(profile, veto.tx, 0, veto.output_meta[0], V);
        BOOST_CHECK_EQUAL(vetoed.txout.nValue, pending.txout.nValue - VETO_FEE);
        const int LAPSE = std::max(R + static_cast<int>(DELAY_PRIMARY), V + static_cast<int>(CONFIRM));

        if (confirmed) {
            // The holder who vetoed cannot confirm; a second holder can, and the
            // whole of what is left goes back to the recovery output it came from.
            VetoSpec own;
            own.action = 2;
            own.holder = 0;
            Expect(RunPool(profile, BuildVeto(profile, pool, {vetoed}, own).tx, {Spent(vetoed)}, V + 1), errors::QSAVE_VETO_HOLDER_INVALID, "confirmation by the holder who vetoed");
            VetoSpec second;
            second.action = 2;
            second.holder = 1;
            second.fee_per_input = VETO_FEE;
            const BuiltVeto confirm = BuildVeto(profile, pool, {vetoed}, second);
            BOOST_REQUIRE_MESSAGE(RunPool(profile, confirm.tx, {Spent(vetoed)}, V + 1, &debug) == "", debug);
            BOOST_CHECK(confirm.tx.vout[0].scriptPubKey == coin.txout.scriptPubKey);
            BOOST_CHECK_EQUAL(confirm.tx.vout[0].nValue, COIN_VALUE - RELEASE_FEE - 2 * VETO_FEE);
            // Nothing reached a destination; the coin is held again, less three fees.
            continue;
        }
        // Lapsed: the completion pays the first destination in full and the
        // last one less the veto's fee. The total is exact.
        const std::vector<std::pair<CAmount, CScript>> after{{SIXTY, ALICE}, {FORTY - VETO_FEE, BOB}};
        const CMutableTransaction done = BuildListCompletion(profile, vetoed, after);
        Expect(RunPool(profile, done, {Spent(vetoed)}, LAPSE - 1), errors::QSAVE_RELEASE_TIMELOCK, "completion before the veto lapses");
        BOOST_REQUIRE_MESSAGE(RunPool(profile, done, {Spent(vetoed)}, LAPSE, &debug) == "", debug);
        BOOST_CHECK(ScriptsAccept(done, {Spent(vetoed)}));
        BOOST_CHECK_EQUAL(vetoed.txout.nValue - SumOut(done), COMPLETION_FEE);
        BOOST_CHECK_EQUAL(SIXTY + (FORTY - VETO_FEE) + RESERVE + RELEASE_FEE + VETO_FEE + COMPLETION_FEE, COIN_VALUE);
        const char* const BAD = errors::QSAVE_PENDING_OUTPUT_INVALID;
        Expect(RunPool(profile, BuildListCompletion(profile, vetoed, list), {Spent(vetoed)}, LAPSE), BAD, "after a veto: the amounts as first signed (the veto's fee paid by nobody)");
        Expect(RunPool(profile, BuildListCompletion(profile, vetoed, {{SIXTY - VETO_FEE, ALICE}, {FORTY, BOB}}), {Spent(vetoed)}, LAPSE), BAD, "after a veto: the fee taken from the first destination");
        Expect(RunPool(profile, BuildListCompletion(profile, vetoed, {{SIXTY - 150, ALICE}, {FORTY - 150, BOB}}), {Spent(vetoed)}, LAPSE), BAD, "after a veto: the fee divided between the two");
        // A second veto of a vetoed output: there is none.
        VetoSpec again;
        again.holder = 2;
        Expect(RunPool(profile, BuildVeto(profile, pool, {vetoed}, again).tx, {Spent(vetoed)}, V + 1), errors::QSAVE_VETO_HOLDER_INVALID, "a veto of a vetoed output");
        // A veto may not take more than the cap: the largest fee is below what the last destination holds.
        VetoSpec greedy;
        greedy.holder = 0;
        greedy.fee_per_input = profile.recovery->maximum_recovery_absolute_fee + 1;
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, greedy).tx, {Spent(pending)}, V), errors::QSAVE_RECOVERY_FEE_EXCEEDED, "a veto fee above the cap");
    }
}

// Owner beats pending, with a destination list: the owner's factor takes back a
// pending output, and a vetoed one, and the pool's release has nothing left
// to spend. With the switch off (a test profile) the owner's path is closed.
BOOST_AUTO_TEST_CASE(owner_beats_a_pending_list_release)
{
    const CScript owner_destination = Dest(0x44);
    const std::vector<std::pair<CAmount, CScript>> list{{SIXTY, ALICE}, {FORTY, BOB}};
    std::string debug;
    for (const bool on : {true, false}) {
        TestPool pool = ShippingControl();
        pool.control.owner_beats_pending = on ? 1 : 0;
        const QSAVEProductionProfile profile = ProfileFor(pool);
        const HeldCoin coin = MakeHeldCoin(profile, 8, COIN_VALUE);
        const BuiltRelease release = BuildRelease(profile, pool, coin, SplitSpec(list));
        BOOST_REQUIRE_MESSAGE(RunPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
        const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
        VetoSpec first;
        const BuiltVeto veto = BuildVeto(profile, pool, {pending}, first);
        BOOST_REQUIRE_MESSAGE(RunPool(profile, veto.tx, {Spent(pending)}, R + 1, &debug) == "", debug);
        const TemplateCoin vetoed = CoinFromOutput(profile, veto.tx, 0, veto.output_meta[0], R + 1);
        for (const TemplateCoin* waiting : {&pending, &vetoed}) {
            const CMutableTransaction own = BuildOwnerRelease(profile, *waiting, {coin.source}, coin.nonce, owner_destination);
            if (!on) {
                Expect(RunPool(profile, own, {Spent(*waiting)}, R + 2), errors::QSAVE_PENDING_OWNER_PATH_DISABLED, "switch off: the owner's factor on a waiting list output");
                continue;
            }
            BOOST_CHECK_MESSAGE(RunPool(profile, own, {Spent(*waiting)}, R + 2, &debug) == "", debug);
            BOOST_CHECK_MESSAGE(RunPool(profile, own, {Spent(*waiting)}, R + 500, &debug) == "", debug);
            // The owner takes the WHOLE output, the claimants' parts and the reserve, to one destination.
            BOOST_CHECK_EQUAL(own.vout[0].nValue, waiting->txout.nValue - 500);
            BOOST_CHECK(own.vout[0].scriptPubKey == owner_destination);
            Expect(RunPool(profile, BuildOwnerRelease(profile, *waiting, {coin.source}, coin.nonce, owner_destination, 500, /*bad_artifact=*/true),
                           {Spent(*waiting)}, R + 2), errors::QSAVE_RELEASE_PROOF_INVALID, "a factor that does not verify");
            const HeldCoin other = MakeHeldCoin(profile, 9, COIN_VALUE);
            Expect(RunPool(profile, BuildOwnerRelease(profile, *waiting, {other.source}, other.nonce, owner_destination), {Spent(*waiting)}, R + 2),
                   errors::QSAVE_RELEASE_SOURCE_UNCOVERED, "another coin's sources");
        }
    }
}

// The rate limit counts a list release as it counts any other: what leaves
// the pool is the output less its reserve, whoever it is divided between.
BOOST_AUTO_TEST_CASE(rate_limit_counts_the_sum)
{
    constexpr uint32_t WINDOW = 10;
    TestPool pool = ShippingControl();
    pool.control.rate_limit_sats = 12'000'000; // one completion (8,999,000) fits, two do not
    pool.control.rate_window_blocks = WINDOW;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const std::vector<std::pair<CAmount, CScript>> list{{SIXTY, ALICE}, {FORTY, BOB}};
    std::string debug;
    std::vector<TemplateCoin> pending;
    for (uint8_t i = 0; i < 2; ++i) {
        const HeldCoin coin = MakeHeldCoin(profile, 20 + i, COIN_VALUE);
        const BuiltRelease release = BuildRelease(profile, pool, coin, SplitSpec(list));
        BOOST_REQUIRE_MESSAGE(ConnectPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
        pending.push_back(CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R));
    }
    const int C = R + DELAY_PRIMARY;
    BOOST_REQUIRE_MESSAGE(ConnectPool(profile, BuildListCompletion(profile, pending[0], list), {Spent(pending[0])}, C, &debug) == "", debug);
    BOOST_CHECK_EQUAL(TestPoolState().ReleasedInWindow(rec.recovery_profile_hash, WINDOW, C + 1), CLAIMANT);
    const CMutableTransaction second = BuildListCompletion(profile, pending[1], list);
    Expect(RunPool(profile, second, {Spent(pending[1])}, C + 1), errors::QSAVE_POOL_RATE_LIMIT, "a second list completion in the window");
    BOOST_CHECK_MESSAGE(RunPool(profile, second, {Spent(pending[1])}, C + WINDOW, &debug) == "", debug);
    // A list release whose completion alone would be over the limit is refused when it is made.
    TestPool tight = ShippingControl();
    tight.control.rate_limit_sats = CLAIMANT - 1;
    tight.control.rate_window_blocks = WINDOW;
    const QSAVEProductionProfile p2 = ProfileFor(tight);
    const HeldCoin c2 = MakeHeldCoin(p2, 22, COIN_VALUE);
    Expect(RunPool(p2, BuildRelease(p2, tight, c2, SplitSpec(list)).tx, {Spent(c2)}, R), errors::QSAVE_POOL_RATE_LIMIT, "a list release that could never complete");
    ResetPoolState();
}

// A release to ONE destination is what it was: a version 3 certificate, the
// state bytes 01 and 02, and a completion of one output. A list completion
// and a single completion in one transaction are each judged by their own form.
BOOST_AUTO_TEST_CASE(single_destination_unchanged)
{
    const TestPool pool = ShippingControl();
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const CScript destination = ReleaseSpec{}.destination;
    std::string debug;
    const HeldCoin one = MakeHeldCoin(profile, 30, COIN_VALUE);
    ReleaseSpec spec;
    spec.reserve_amount = RESERVE;
    spec.claimant_amount = CLAIMANT;
    const BuiltRelease single = BuildRelease(profile, pool, one, spec);
    BOOST_CHECK_EQUAL(single.cert.certificate_version, 3);
    const Bytes enc = EncodeClaimCertificate(single.cert);
    BOOST_CHECK_EQUAL(enc[0], 3);
    BOOST_CHECK_EQUAL(enc[1], 0);
    BOOST_REQUIRE_MESSAGE(RunPool(profile, single.tx, {Spent(one)}, R, &debug) == "", debug);
    BOOST_CHECK_EQUAL(EncodeTemplateState(single.first_output_meta)[0], 1);
    BOOST_CHECK(!single.first_output_meta.state.destination_list);
    const TemplateCoin pending_single = CoinFromOutput(profile, single.tx, 0, single.first_output_meta, R);
    BOOST_CHECK_MESSAGE(RunPool(profile, BuildCompletion(profile, {pending_single}, {destination}), {Spent(pending_single)}, R + DELAY_PRIMARY, &debug) == "", debug);
    // A single pending output cannot be completed as a list of two that adds up to its amount.
    const CAmount d = single.first_output_meta.state.destination_amount;
    Expect(RunPool(profile, BuildListCompletion(profile, pending_single, {{d - 1000, destination}, {1000, ALICE}}), {Spent(pending_single)}, R + DELAY_PRIMARY),
           errors::QSAVE_PENDING_OUTPUT_INVALID, "a single-destination release completed as a list");

    // One transaction completing a list output and a single output.
    const HeldCoin two = MakeHeldCoin(profile, 31, COIN_VALUE);
    const std::vector<std::pair<CAmount, CScript>> list{{SIXTY, ALICE}, {FORTY, BOB}};
    const BuiltRelease split = BuildRelease(profile, pool, two, SplitSpec(list));
    BOOST_REQUIRE_MESSAGE(RunPool(profile, split.tx, {Spent(two)}, R, &debug) == "", debug);
    const TemplateCoin pending_list = CoinFromOutput(profile, split.tx, 0, split.first_output_meta, R);
    CMutableTransaction both = BuildListCompletion(profile, pending_list, list);
    const CMutableTransaction tail = BuildCompletion(profile, {pending_single}, {destination});
    both.vin.push_back(tail.vin[0]);
    for (const CTxOut& o : tail.vout) both.vout.push_back(o);
    BOOST_CHECK_MESSAGE(RunPool(profile, both, {Spent(pending_list), Spent(pending_single)}, R + DELAY_PRIMARY, &debug) == "", debug);
    BOOST_CHECK_EQUAL(pending_list.txout.nValue + pending_single.txout.nValue - SumOut(both), COMPLETION_FEE + 500);
}

BOOST_AUTO_TEST_SUITE_END()
