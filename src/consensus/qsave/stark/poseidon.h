// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_QSAVE_STARK_POSEIDON_H
#define BITCOIN_CONSENSUS_QSAVE_STARK_POSEIDON_H

#include <consensus/qsave/stark/field.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>

namespace QSAVE::stark {

/**
 * Poseidon hash function over the Goldilocks field.
 *
 * Parameters:
 *   Width:    12 (state elements)
 *   Rate:     8 (input elements per absorption)
 *   Capacity: 4
 *   S-box:    x^7 (alpha = 7)
 *   Rounds:   8 full + 22 partial = 30 total
 *   Schedule: 4 full, 22 partial, 4 full
 *
 * PROVENANCE: the structural parameters (width, rate,
 * capacity, S-box exponent, round schedule) follow the Poseidon paper
 * recommendations for the Goldilocks field. The round constants and the MDS
 * matrix below are derived from the published nothing-up-my-sleeve seed
 *   "Bitcoin_OP_ZKSTARKVERIFY_Poseidon_Goldilocks_w12_alpha7"
 * by the deterministic procedure documented at each array and implemented by
 * tools/gen_poseidon_constants.py. The unit test qsave_poseidon_tests.cpp
 * RE-DERIVES every constant from that seed (via CSHA256, independently of the
 * arrays below) and asserts byte equality, and pins the permutation/sponge
 * outputs to an independent reference. They are NOT taken from Plonky2/Miden;
 * the seed derivation is the verifiable provenance. Do not edit a constant by
 * hand — change the seed/procedure and regenerate, or the provenance test fails.
 */

inline constexpr int POSEIDON_WIDTH = 12;
inline constexpr int POSEIDON_RATE = 8;
inline constexpr int POSEIDON_CAPACITY = 4;
inline constexpr int POSEIDON_FULL_ROUNDS = 8;
inline constexpr int POSEIDON_PARTIAL_ROUNDS = 22;
inline constexpr int POSEIDON_TOTAL_ROUNDS = POSEIDON_FULL_ROUNDS + POSEIDON_PARTIAL_ROUNDS; // 30
inline constexpr int POSEIDON_HALF_FULL = POSEIDON_FULL_ROUNDS / 2; // 4

/**
 * Round constants: 30 rounds * 12 elements = 360 constants.
 *
 * All values are reduced mod p = 2^64 - 2^32 + 1 (Goldilocks prime).
 *
 * Derived from verifiable seed using SHA256 counter mode:
 *   Seed: "Bitcoin_OP_ZKSTARKVERIFY_Poseidon_Goldilocks_w12_alpha7"
 *   constant[i] = LE64(SHA256(seed || "rc" || LE32(i))[0:8]) mod p
 * Generation script: tools/gen_poseidon_constants.py
 */
// clang-format off
inline constexpr uint64_t ROUND_CONSTANTS_RAW[POSEIDON_TOTAL_ROUNDS * POSEIDON_WIDTH] = {
    // Round 0 (full round, indices 0-11)
    0xbe9633e77e25146eULL, 0x7196e95ede335edcULL, 0x22c20785169a7e3cULL, 0x115185d8095f66faULL,
    0xc3b683576d87edefULL, 0x871205a7a7b6eb63ULL, 0xfb0734629c87b462ULL, 0x62f1a4253caab356ULL,
    0x9c866268be4c4ab7ULL, 0xf587beff8596440aULL, 0x5982246286cf15ceULL, 0x2287125f724c90c7ULL,
    // Round 1 (full round, indices 12-23)
    0x6e015a0591f9b6a2ULL, 0x71977bb7e55ef549ULL, 0xcaa74072f2c0edd3ULL, 0x544b35ff09ad289eULL,
    0x185caeadff55a1e3ULL, 0x1172629bbc12bde7ULL, 0x8bb067e81acaf7a2ULL, 0xda3cf425553397d0ULL,
    0xb5a3f5366cf051b8ULL, 0xd0d9b385d77d7c98ULL, 0x276a64df7a530d36ULL, 0xaa51146d401f22c9ULL,
    // Round 2 (full round, indices 24-35)
    0x5dd4d8464c9dedd4ULL, 0x868c936ddf038fe0ULL, 0x599ea513d09d4a23ULL, 0xce77d755670dc646ULL,
    0x3d48c934e999891cULL, 0x9d9fb8cd4b4cc2bfULL, 0xd17fc5b028f0f668ULL, 0x8005ccc77ad4b9f3ULL,
    0xed7acc3f835cb3c0ULL, 0xa34dcac8dd005760ULL, 0x8c6cce94375be67fULL, 0x9a5d79e1a60716aeULL,
    // Round 3 (full round, indices 36-47)
    0x0cdad3230c9f1f72ULL, 0x32b8205f5f85ab7eULL, 0xfb113c8f4cc9650bULL, 0x32ec6386cfef815eULL,
    0x62f93308e4f91478ULL, 0xdea1cac8b8c91b61ULL, 0x6477b782c4c93645ULL, 0x97ed5949db62a6aeULL,
    0xd3263d831f781c87ULL, 0xfb39c809891dcf3bULL, 0x214c053285ee7943ULL, 0x2cce441a9cc0ec60ULL,
    // Round 4 (partial round, indices 48-59)
    0x331cdc9358bd840cULL, 0xf5942b010ad686d8ULL, 0x5032e895dacfc73bULL, 0xf88bf8693ee95227ULL,
    0x4162064042d4a578ULL, 0x0a0b8da182a897b7ULL, 0xb8e3f6cb6138b556ULL, 0xb074c85246e8891fULL,
    0xc87051c907b85337ULL, 0x16b07bf41e304f9eULL, 0x2586f9ff56bf37c9ULL, 0x2c8a5386933dc99bULL,
    // Round 5 (partial round, indices 60-71)
    0x545e65330d764f6cULL, 0xa08a3a6cc5be37eaULL, 0x3d1f52753f1e5806ULL, 0xcd402199bcfd83e1ULL,
    0x2bb6900b4d63e1dfULL, 0xd4641256301d818dULL, 0xa3ccdce68b9dd256ULL, 0x19dc11668211d5b6ULL,
    0x6ac2136c240b413cULL, 0xae133315b91f8879ULL, 0x69f8592b61458580ULL, 0x667cdc98fe94bd67ULL,
    // Round 6 (partial round, indices 72-83)
    0xdc99d6ed4eb744f2ULL, 0x36c5eb955ac78655ULL, 0xd520a14a443dbb3dULL, 0x3180004210c195d2ULL,
    0xeac079a886b2cfa0ULL, 0x7ca083a6925fd77dULL, 0xc5f42c3e277203a2ULL, 0xd43302c6722026c7ULL,
    0x7006cd257b6e2841ULL, 0x4267889151d0b9e4ULL, 0x4f0de59693e15bbaULL, 0x240e38f8b870419dULL,
    // Round 7 (partial round, indices 84-95)
    0xeb9b90b7cd6a8ecfULL, 0x8703839c3bb13ed1ULL, 0x63e2538b7802492cULL, 0x4954b7fc9a91163dULL,
    0xbff0028d1f66ce83ULL, 0x805d196a494103edULL, 0x01680cd8ea3d0b4cULL, 0x0f0354c8d37a70b2ULL,
    0x6644d2fecdea84afULL, 0xc19d586693551774ULL, 0x3cfccb8245e9474eULL, 0x0d5f6af33fab7deeULL,
    // Round 8 (partial round, indices 96-107)
    0x63d93c4a6fe5f50eULL, 0x5addcf7aa028b9cfULL, 0xe643bf5e78649afdULL, 0xa5404aa023bdebbfULL,
    0x15369b72292a9bc5ULL, 0x657046e771944e56ULL, 0x4a50ea8842d5f27fULL, 0xef9015f93a5dc7b1ULL,
    0x9d98c244bd87790bULL, 0xe0aa9b6643cfe8aaULL, 0x9b2b87538c93dbb2ULL, 0x6239ace7c303104aULL,
    // Round 9 (partial round, indices 108-119)
    0x55dc04fcda104dfbULL, 0x0e1ba8c05efa62fcULL, 0xe1b824a9d9b87816ULL, 0x20fcc3020461572fULL,
    0xce9eb954c8e5c1caULL, 0x171075af2b0a0085ULL, 0x4ab9d538a388d9adULL, 0x132c7824abdca8efULL,
    0x7c484bcdc8a48b6aULL, 0x81b80f84ec7f8b9fULL, 0x6b12aa0a4aa0dbf4ULL, 0xcfc0944c8711dfbeULL,
    // Round 10 (partial round, indices 120-131)
    0xa615ba28a9169713ULL, 0x87896f18e11d6567ULL, 0x755286db9b48e64eULL, 0xc5d4cc3ffd270a8eULL,
    0x00180a4f2e2b165dULL, 0x65065c2cacc8832aULL, 0xc5bdb618355a9fcdULL, 0x77694e472cab63b4ULL,
    0x2bdb7a1ecc35d868ULL, 0x93f1609ef4258ab7ULL, 0xfb877cb64b5f09beULL, 0x2264dcde83e445bcULL,
    // Round 11 (partial round, indices 132-143)
    0xd023933ff292b342ULL, 0x9506a11b47a3daccULL, 0xa7b444955db8cf97ULL, 0x3a41e2e11dbe9e50ULL,
    0xadd61459ab60d2c2ULL, 0x39714c6c8239fd12ULL, 0x523090ae13ab2f6eULL, 0x04dab3a53b49efedULL,
    0xcd017cda064425edULL, 0xf69027c1f6d6101fULL, 0x0d4ba746041eeabaULL, 0xb01c620380f04cceULL,
    // Round 12 (partial round, indices 144-155)
    0x25bac463405c386eULL, 0x306c58c2f592e0bdULL, 0xb6e850b938ce594eULL, 0x22269c07b6cbd9d2ULL,
    0xa42e6aeb620350c1ULL, 0x95b71726e7dcbd71ULL, 0xef84aac8542f305cULL, 0x2b3b79c3887ba343ULL,
    0x9c43436cf0c9dd68ULL, 0x0e113501eaf4020aULL, 0xbbf93a9846311049ULL, 0xd68e4e4fe8eaf2fdULL,
    // Round 13 (partial round, indices 156-167)
    0xa0197fbf019f2acdULL, 0x6d699aeffae6d1c4ULL, 0xf5cea68abec3d602ULL, 0xe60525afb3066df5ULL,
    0x13f727c303626822ULL, 0xe6a8436809844c0dULL, 0x957a0d84f7587f3fULL, 0x746952664b6c9e58ULL,
    0x5642020d132c25d3ULL, 0xedb0254ce19cf6cfULL, 0xce41c3259f98fa53ULL, 0x8eded39fa84ddc77ULL,
    // Round 14 (partial round, indices 168-179)
    0x4af6a12b7f51e97bULL, 0x4ffad92669561f57ULL, 0x061cec7c6530921aULL, 0xb8f6083d155b943fULL,
    0x009a29db997b3694ULL, 0x579238c0b8dabac0ULL, 0x988a4ce3f70c4a38ULL, 0xe3f7cbae1da36309ULL,
    0x68544d4a8f98905cULL, 0xcc3ffc78dfb638d0ULL, 0x58010e9ef2045bf9ULL, 0xad76b7796f32fe9aULL,
    // Round 15 (partial round, indices 180-191)
    0x05430599a9a517c6ULL, 0x14b6938536eb4c0cULL, 0x0cd662597afeef72ULL, 0x913b4d3e11a9e33cULL,
    0x9f4832d5c6cc1d08ULL, 0x76181e30509b5bfcULL, 0xbb4e00bf8e2f3129ULL, 0xf5db277bd068ecf7ULL,
    0xfeb1a4e3aae60d3dULL, 0xda5069225f8ce1b7ULL, 0x87dd654ceb39049bULL, 0x5ae551d4b5c510d9ULL,
    // Round 16 (partial round, indices 192-203)
    0x5871e534042ca844ULL, 0xb9bf56122f300143ULL, 0x108a45f2f85a693dULL, 0x9e59d81691a7703bULL,
    0xbcaaa9ba9bd117acULL, 0x08912335165e6b31ULL, 0x16d065d819139240ULL, 0x3cf105c662b6af6aULL,
    0x6123b3c6d0225d17ULL, 0x18b62292c483198bULL, 0x4d252aa758d847e4ULL, 0x816fe5908702feb5ULL,
    // Round 17 (partial round, indices 204-215)
    0x54bc272a51895464ULL, 0xd20ff909797d27e2ULL, 0xc91c282b10fd45b6ULL, 0xce54d2c860b758c3ULL,
    0xa8d29ca0fe076303ULL, 0x9a9eac10f91eea91ULL, 0x42484c6fdd5313ebULL, 0x60337e6d8a7983e7ULL,
    0x3118200d6de96bbeULL, 0x1dbc02718eb2dcfcULL, 0x4946d5c01b98a0e4ULL, 0xc9f4ae4da798fcf1ULL,
    // Round 18 (partial round, indices 216-227)
    0x778dc9eaffd5342dULL, 0xe70c68606daa10d3ULL, 0xfafe947036be22c4ULL, 0x82db27cbda098002ULL,
    0x631cab9f8ba38524ULL, 0x09518f18c2b329cdULL, 0x0f5a2cf38069db0eULL, 0xc3223a16162bbdd1ULL,
    0xcf4a902a9bbc6cb5ULL, 0xfab609210d88d60fULL, 0xcddea6114f338310ULL, 0xe998c95ca7d4595eULL,
    // Round 19 (partial round, indices 228-239)
    0x22375d02eebf8cfeULL, 0x208dda353b3160d3ULL, 0x70f02e957e51a6c5ULL, 0x2be8b516f795967eULL,
    0x8f07cbc2b4410a0eULL, 0x864880afe66eb0caULL, 0x4a628d31d8d1451eULL, 0x500b9174abc14418ULL,
    0x54b127eece47970bULL, 0xe714509e31fd24d8ULL, 0x4a359ed03ac3963cULL, 0xcf19577c046312eaULL,
    // Round 20 (partial round, indices 240-251)
    0x548f55ab06f561adULL, 0x39450e3b20921a9eULL, 0xda7ccb60ff6d65cbULL, 0x3ca48bdf25d9219fULL,
    0x772dda0340cffd9cULL, 0x86581b4661ce0f08ULL, 0x06845deaaf2ec7edULL, 0xfa94edcfc11a8d29ULL,
    0x29c3d3fc96aab632ULL, 0x8531ca86cf0e8acaULL, 0xa8db3cad55ef2348ULL, 0x4ba1d1a34e8251efULL,
    // Round 21 (partial round, indices 252-263)
    0x4173a3722e62a1cbULL, 0x31c4000a8b8806edULL, 0xa9f3a52497cf0b03ULL, 0x501d4e1f0ed29e89ULL,
    0x5dbe0545fa668b2bULL, 0x4624c5669acf0693ULL, 0x3431d922cf13bc20ULL, 0xf460a81ad2f6b6bfULL,
    0x3d10323804a7a7fdULL, 0xa4b4e9b313e76badULL, 0xe4f62531ba581e3eULL, 0xcdd465a8b828496cULL,
    // Round 22 (partial round, indices 264-275)
    0x24a6efcac7eb7dc5ULL, 0xef3ae9a6248b7ab2ULL, 0x6b9cfe05245753e1ULL, 0xe50aacdcfd4c3d87ULL,
    0xf519afc6503b0437ULL, 0xaa3c50fb7a4dcb44ULL, 0x466311108988fd5fULL, 0x8b0d393d01dc077dULL,
    0x3e70743c2f8b2fc0ULL, 0x07fcc6eef799f58cULL, 0xad9f7cd5f57d397bULL, 0xab49e454665ff25fULL,
    // Round 23 (partial round, indices 276-287)
    0x07f1e51dec9335b2ULL, 0x61f1bcea4524114cULL, 0xda08c348306a1c24ULL, 0x6ee04e441554817dULL,
    0xfdf00973346bb020ULL, 0x8a702bde4f6a9c53ULL, 0x8a638187c2e7c348ULL, 0x7fa1a1bff9510253ULL,
    0x22b017b1017171bcULL, 0x7fec5e1269c5988cULL, 0xcfce1d67d7358f8cULL, 0x4b2699ffdfa7a23fULL,
    // Round 24 (partial round, indices 288-299)
    0x889a7e99cae97a45ULL, 0x69387f7571ffffcbULL, 0x5f7a6348e3ad0a60ULL, 0xe1778517c8bbd1ceULL,
    0xaa6e9a5036850b3fULL, 0x1008ecb7b85c7b59ULL, 0x3e9eab34ac4dec5bULL, 0x487c52fecdbaec5bULL,
    0xb349d3d6f8a675bfULL, 0x02834c071b1ec2d1ULL, 0x8adc3496f82ff73dULL, 0x601c4bcbc7d7db45ULL,
    // Round 25 (partial round, indices 300-311)
    0x85c132a43d415d07ULL, 0xb9c9e025b9b4b7c6ULL, 0xd9f729a39d3e1fd2ULL, 0x9bdf962759dd523eULL,
    0xda399b46ff34660dULL, 0x169e4417d7fc9121ULL, 0x8e6f4f15d11a12f5ULL, 0x1400aeaf62ab6e1aULL,
    0xd32fc1353c4d40ffULL, 0xa3d9f086e1f3d302ULL, 0x035fa0928ffc4818ULL, 0xce8721cea0009d89ULL,
    // Round 26 (full round, indices 312-323)
    0x264974e4bf248c40ULL, 0x41197c2d754fe970ULL, 0x4c4bc0e1d25b16d8ULL, 0x6de8a56d04474254ULL,
    0x1e7ce24a647862abULL, 0x6d017214aa31f873ULL, 0xb2aef14aebe81eacULL, 0x9ab3a53c312a7608ULL,
    0xceda5be03262829cULL, 0x6dea6808f5971235ULL, 0x995306e934077ee0ULL, 0x905fc966261c2b5cULL,
    // Round 27 (full round, indices 324-335)
    0xafa760c213b18fa5ULL, 0x2114482e081eb951ULL, 0x8ac5983b718408e8ULL, 0xc69da779df543b73ULL,
    0x4f243c54c819b59aULL, 0xe8efdb8a60b13c8eULL, 0xa29812a717bca633ULL, 0xbfef7d4b69be40b6ULL,
    0x5189954dabcad69cULL, 0x029223a5fba63111ULL, 0x49168bf2d4166ec8ULL, 0x6a23c69b9903636bULL,
    // Round 28 (full round, indices 336-347)
    0x7683040bc9e450ddULL, 0x1e1a651f3cdcaa00ULL, 0x8af425054e19be3cULL, 0xed9452376d4dea21ULL,
    0xa1f187bb9a42714cULL, 0xa924d47d8d8618bbULL, 0x49c8601d49be3c4fULL, 0x74eda847fffba889ULL,
    0xf7da163ad9e2bbd2ULL, 0x529c15d4c9ed8354ULL, 0x0012b06ff44a4936ULL, 0x5097b9049bbcb024ULL,
    // Round 29 (full round, indices 348-359)
    0xbbc534ebc0ef59feULL, 0xa6c5901e9ec24778ULL, 0x298854ed684ad72bULL, 0x06bc2aed6526e81eULL,
    0x3c51fd9707c54e5fULL, 0x5fa8d1533ade09e3ULL, 0x3f4489379465863aULL, 0xe54d7478443c55beULL,
    0xa8097f3e05779dcdULL, 0x65d3398bbf6e77aeULL, 0xf28709cd544c002aULL, 0x013e0e0a738a6ddeULL,
};
// clang-format on

/**
 * MDS (Maximum Distance Separable) matrix for Poseidon.
 * 12x12 Cauchy matrix — guaranteed MDS by construction.
 *
 * Derived from verifiable seed using Cauchy construction:
 *   Seed: "Bitcoin_OP_ZKSTARKVERIFY_Poseidon_Goldilocks_w12_alpha7"
 *   x[i] = LE64(SHA256(seed || "mds" || LE32(i))[0:8]) mod p, i=0..11
 *   y[j] = LE64(SHA256(seed || "mds" || LE32(12+j))[0:8]) mod p, j=0..11
 *   M[i][j] = (x[i] - y[j])^{-1} mod p
 * Cauchy matrices are MDS when all x[i], y[j] are distinct and
 * x[i] != y[j] for all i,j (verified during generation).
 * Generation script: tools/gen_poseidon_constants.py
 */
// clang-format off
inline constexpr uint64_t MDS_MATRIX_RAW[POSEIDON_WIDTH * POSEIDON_WIDTH] = {
    // Row 0
    0xb0f3a69584ae9b69ULL, 0x23cfe102a04045feULL, 0x27d4de1dc2ed92e8ULL, 0x9bc9b3c639521959ULL,
    0x2abe5af5116c8efcULL, 0x940368eb256ef664ULL, 0x78c800ac8b353fbeULL, 0x31446e271f7d0df7ULL,
    0x4dea95e065f94a90ULL, 0x2cb64a8b08e41ae4ULL, 0xb65a1301198af096ULL, 0x64ef2c472d60ae78ULL,
    // Row 1
    0x05b082df950e1b6eULL, 0xae2f5f90171f510dULL, 0x40a313aa3ff05eb6ULL, 0xcdc7a369c4b95348ULL,
    0x9f3b8e2e684efcceULL, 0x6db1a7a7146e8b55ULL, 0x984bdcad0942f80cULL, 0x8a3315e4b211df72ULL,
    0x0a5f03a7f7ffd7d9ULL, 0x5b440a840ee9651aULL, 0x75f8c3c460a4f102ULL, 0xc12566eec9e04e3cULL,
    // Row 2
    0x28c2260d107cb89aULL, 0x4b74b9e6f10f7be4ULL, 0xd44dfe16f2e88cd5ULL, 0xea9522e68cc9d513ULL,
    0x9e8241a64eca2e71ULL, 0xf1d2ac96672b6bd7ULL, 0x6e9200a2f01473ebULL, 0x7a3e78bbd70e62adULL,
    0xccf1099710706736ULL, 0x78e9116438975051ULL, 0x5dc6ce18c5276025ULL, 0x7661c992f0e4db3cULL,
    // Row 3
    0xa70775cc7bf86a00ULL, 0x36056451fa1ac385ULL, 0x0dadada235b44638ULL, 0x85a10dd157230a75ULL,
    0x002a7308d08df04cULL, 0xca10277ec03cea1eULL, 0x341ed5916f5c936bULL, 0x700f1e2d28bfb591ULL,
    0xf688794143e8278fULL, 0xa5a23524d5622162ULL, 0x9721079e038e19dfULL, 0x8fa02776f322015bULL,
    // Row 4
    0xa8d8871d4880426eULL, 0xbb5c79201faf7830ULL, 0x16e64939db80a0fcULL, 0xf00fd2735571dbe9ULL,
    0xfc5b523a8d66d405ULL, 0x96d0f11fb355d757ULL, 0x61936e491a2fe444ULL, 0x60077a270c0006ddULL,
    0x3f882912e0f3babcULL, 0x5fd4cba2f8a2f4b0ULL, 0x2ebfea3e0a7bd3d5ULL, 0x0aed40149c0b844aULL,
    // Row 5
    0xc67efe8c3ba4e49bULL, 0xba65793171429840ULL, 0xeae496ee9bc4aca1ULL, 0x727d74f6abff195eULL,
    0x2a165297a4ad278bULL, 0x740663984429376fULL, 0xba34d7ec8f065f11ULL, 0xbf789274121baeadULL,
    0x08208128b73c545bULL, 0x315adc672c741857ULL, 0xfb70916d046f6939ULL, 0x294842e6c72c1e19ULL,
    // Row 6
    0x592656510bd4a5edULL, 0x113d3547e7317761ULL, 0x8e3bc50d93b1d06aULL, 0xe53863952edbc56aULL,
    0xfd759187370d1ec6ULL, 0xb27d6884f5010b02ULL, 0x780040e93dad99deULL, 0x15c6fe34d019e7c8ULL,
    0xb361e5a98ee0fb43ULL, 0x31b73b346be9768cULL, 0x867149e88f48dc87ULL, 0xcef11cf2519cc5c9ULL,
    // Row 7
    0x86948580852e3b00ULL, 0x30f276f7a526408dULL, 0x49eb906fd89207f6ULL, 0xbb9d6b7c3dae7400ULL,
    0xad749ac96910782cULL, 0xbc0bd11692d02a13ULL, 0xcd6bbb04062f5c64ULL, 0x76f89eb5587602cdULL,
    0x9f67aff9eec58462ULL, 0xb7d66e9a7bde9723ULL, 0xd3ce9ab7183ba4f9ULL, 0x4549d078212f54b2ULL,
    // Row 8
    0xa8ceda908a762740ULL, 0xe437fa11c489f525ULL, 0xc8e5c5a3ed773bb8ULL, 0x13e1c7b48aeab5cfULL,
    0x4d3d64ce9ef4ea16ULL, 0x72167eb99441c873ULL, 0x1dfa4561dac5c77bULL, 0x3cd0edbcc2ef6d14ULL,
    0x5ec3f6d2cd2c613cULL, 0x9e7eb518e717384eULL, 0x4185da0fe866087aULL, 0xa9178c12e9e52e8aULL,
    // Row 9
    0x7947e5e1c3b1a74eULL, 0xe893bcbddf552db3ULL, 0xb31a930bd895bea8ULL, 0xbb5530c8526a55aaULL,
    0x05e6d5dad788bdbaULL, 0x8b294ce574c085e9ULL, 0x8bee82787c9ae62bULL, 0xb94eca6e7fe5453eULL,
    0x34aca2dc33991b31ULL, 0x4f23bd132feb4a70ULL, 0x503ab03a1cdc78fdULL, 0x70ea737b94ca6d94ULL,
    // Row 10
    0x6840f069a830be23ULL, 0x14cbeee42673a014ULL, 0x8ffb2c59476f31b1ULL, 0xc11c9463bcba9095ULL,
    0x75f7f868fa1b1782ULL, 0x4841d460e385f62eULL, 0xde259d5d4718ea94ULL, 0x15e12233bc625bd2ULL,
    0x71758ae9e4f1ef3aULL, 0xb83e274fff880532ULL, 0x63112a000c9c4633ULL, 0x224f73804cdc1374ULL,
    // Row 11
    0xc438fd70997fe662ULL, 0x0f9832f895e36d18ULL, 0xf3afe7e7ef31c06aULL, 0x49e1da440a978f54ULL,
    0xbd52227a966d2315ULL, 0x69200dd9b65d765aULL, 0x0bfcf2aa83ab0d48ULL, 0x3a0e15f384babd4bULL,
    0x1ca0f07cead97346ULL, 0xb8263a24fb90324dULL, 0x8f4a30aa4160cfd7ULL, 0x1c6010e86aa73d24ULL,
};
// clang-format on

/** Load round constants into Fp. The raw constants are canonical (< p) by the
 *  seed derivation — asserted by qsave_poseidon_tests.cpp — so FromRaw is exact
 *  and no per-element reduction is needed. */
inline std::array<Fp, POSEIDON_TOTAL_ROUNDS * POSEIDON_WIDTH> LoadRoundConstants()
{
    std::array<Fp, POSEIDON_TOTAL_ROUNDS * POSEIDON_WIDTH> rc;
    for (int i = 0; i < POSEIDON_TOTAL_ROUNDS * POSEIDON_WIDTH; i++) {
        rc[i] = Fp::FromRaw(ROUND_CONSTANTS_RAW[i]);
    }
    return rc;
}

/** Load the MDS matrix into Fp (constants canonical by construction; see above). */
inline std::array<Fp, POSEIDON_WIDTH * POSEIDON_WIDTH> LoadMDSMatrix()
{
    std::array<Fp, POSEIDON_WIDTH * POSEIDON_WIDTH> mds;
    for (int i = 0; i < POSEIDON_WIDTH * POSEIDON_WIDTH; i++) {
        mds[i] = Fp::FromRaw(MDS_MATRIX_RAW[i]);
    }
    return mds;
}

/** Apply the MDS matrix to the state in-place. */
inline void ApplyMDS(std::array<Fp, POSEIDON_WIDTH>& state,
                     const std::array<Fp, POSEIDON_WIDTH * POSEIDON_WIDTH>& mds)
{
    std::array<Fp, POSEIDON_WIDTH> new_state;
    for (int i = 0; i < POSEIDON_WIDTH; i++) {
        Fp acc = Fp::Zero();
        for (int j = 0; j < POSEIDON_WIDTH; j++) {
            acc = acc + mds[i * POSEIDON_WIDTH + j] * state[j];
        }
        new_state[i] = acc;
    }
    state = new_state;
}

/**
 * Poseidon permutation: applies 30 rounds (4 full, 22 partial, 4 full).
 *
 * Full round: add round constants, S-box on all elements, then MDS.
 * Partial round: add round constants, S-box on first element only, then MDS.
 */
inline void PoseidonPermute(std::array<Fp, POSEIDON_WIDTH>& state)
{
    static const auto rc = LoadRoundConstants();
    static const auto mds = LoadMDSMatrix();

    int round = 0;

    // First half of full rounds (4)
    for (int r = 0; r < POSEIDON_HALF_FULL; r++, round++) {
        // Add round constants
        for (int i = 0; i < POSEIDON_WIDTH; i++) {
            state[i] = state[i] + rc[round * POSEIDON_WIDTH + i];
        }
        // Full S-box: x^7 on all elements
        for (int i = 0; i < POSEIDON_WIDTH; i++) {
            state[i] = state[i].PowSeven();
        }
        // MDS mix
        ApplyMDS(state, mds);
    }

    // Partial rounds (22)
    for (int r = 0; r < POSEIDON_PARTIAL_ROUNDS; r++, round++) {
        // Add round constants
        for (int i = 0; i < POSEIDON_WIDTH; i++) {
            state[i] = state[i] + rc[round * POSEIDON_WIDTH + i];
        }
        // Partial S-box: x^7 on first element only
        state[0] = state[0].PowSeven();
        // MDS mix
        ApplyMDS(state, mds);
    }

    // Second half of full rounds (4)
    for (int r = 0; r < POSEIDON_HALF_FULL; r++, round++) {
        // Add round constants
        for (int i = 0; i < POSEIDON_WIDTH; i++) {
            state[i] = state[i] + rc[round * POSEIDON_WIDTH + i];
        }
        // Full S-box
        for (int i = 0; i < POSEIDON_WIDTH; i++) {
            state[i] = state[i].PowSeven();
        }
        // MDS mix
        ApplyMDS(state, mds);
    }
}

/**
 * Poseidon sponge hash: absorb variable-length input, squeeze 4 Fp elements.
 * Uses rate=8, capacity=4 with zero-initialized capacity.
 *
 * Domain separation: the input length is ADDED (field addition
 * mod p — NOT XOR) into the last capacity element (state[11]) before the
 * first permutation, preventing collisions between inputs of different
 * lengths that would otherwise produce the same zero-padded absorption
 * pattern (e.g., [a] vs [a, 0, ..., 0]). Lengths are distinct mod p for all
 * realistic sizes (len < p).
 *
 * PRECONDITION: `input` must point to at least `len` elements,
 * and len < p (callers pass small fixed counts; the length-domain-separation
 * argument assumes distinct lengths map to distinct field elements).
 *
 * Returns the first 4 elements of the rate portion after final permutation.
 */
inline std::array<Fp, POSEIDON_CAPACITY> PoseidonHash(const Fp* input, size_t len)
{
    // All consensus callers absorb tiny fixed-size inputs; this
    // bound keeps the length-encoding injective and catches wild `len` values
    // from a corrupted caller in debug builds.
    assert(len <= (static_cast<size_t>(1) << 32));
    std::array<Fp, POSEIDON_WIDTH> state{};
    // Zero-initialize state (capacity portion stays zero at start)

    // Encode input length in the last capacity element for domain separation
    // (field addition mod p; see header note). Ensures
    // PoseidonHash(x, n) != PoseidonHash(x || 0...0, m) for n != m.
    state[POSEIDON_WIDTH - 1] = state[POSEIDON_WIDTH - 1] + Fp(static_cast<uint64_t>(len));

    size_t pos = 0;
    while (pos < len) {
        // Absorb up to RATE elements
        size_t chunk = (len - pos < static_cast<size_t>(POSEIDON_RATE))
                           ? (len - pos) : static_cast<size_t>(POSEIDON_RATE);
        for (size_t i = 0; i < chunk; i++) {
            state[i] = state[i] + input[pos + i];
        }
        pos += chunk;

        // Permute
        PoseidonPermute(state);
    }

    // If len == 0, permute once (length already encoded in capacity)
    if (len == 0) {
        PoseidonPermute(state);
    }

    // Squeeze: return first CAPACITY elements from the rate portion.
    // (Rate is state[0..RATE-1], capacity is state[RATE..WIDTH-1])
    std::array<Fp, POSEIDON_CAPACITY> digest;
    for (int i = 0; i < POSEIDON_CAPACITY; i++) {
        digest[i] = state[i];
    }
    return digest;
}

/**
 * Merkle-friendly 2-to-1 hash: absorb 8 Fp elements (left[4] || right[4]),
 * squeeze 4 Fp elements as digest.
 */
inline std::array<Fp, POSEIDON_CAPACITY> PoseidonMerkleHash(
    const std::array<Fp, POSEIDON_CAPACITY>& left,
    const std::array<Fp, POSEIDON_CAPACITY>& right)
{
    std::array<Fp, POSEIDON_RATE> input;
    for (int i = 0; i < POSEIDON_CAPACITY; i++) {
        input[i] = left[i];
        input[POSEIDON_CAPACITY + i] = right[i];
    }
    return PoseidonHash(input.data(), POSEIDON_RATE);
}

/**
 * Hash a set of Fp values into a digest (for Merkle tree leaves).
 */
inline std::array<Fp, POSEIDON_CAPACITY> PoseidonHashLeaf(const Fp* values, size_t count)
{
    return PoseidonHash(values, count);
}

} // namespace QSAVE::stark

#endif // BITCOIN_CONSENSUS_QSAVE_STARK_POSEIDON_H
