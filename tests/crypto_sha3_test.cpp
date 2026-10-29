#include "test_util.h"

#include <crypto_static_lib/sha3.h>

#include <span>
#include <string>
#include <vector>

namespace {

using namespace crypto_static_lib;

std::vector<std::uint8_t> as_bytes(std::string_view text) {
    return std::vector<std::uint8_t>(text.begin(), text.end());
}

void test_sha3_256() {
    CHECK_BYTES(sha3_256::hash({}),
                test_util::from_hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"));
    CHECK_BYTES(sha3_256::hash(as_bytes("abc")),
                test_util::from_hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));
}

void test_sha3_384() {
    CHECK_BYTES(sha3_384::hash({}),
                test_util::from_hex("0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a"
                                    "c3713831264adb47fb6bd1e058d5f004"));
    CHECK_BYTES(sha3_384::hash(as_bytes("abc")),
                test_util::from_hex("ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
                                    "98d88cea927ac7f539f1edf228376d25"));
}

void test_sha3_512() {
    CHECK_BYTES(sha3_512::hash({}),
                test_util::from_hex("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
                                    "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"));
    CHECK_BYTES(sha3_512::hash(as_bytes("abc")),
                test_util::from_hex("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                                    "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"));
}

void test_shake128() {
    shake128 xof;
    CHECK(xof.squeeze(0).empty());
    // squeeze(0) must not finalize: further updates remain legal.
    xof.update(as_bytes("a"));
    xof.update(as_bytes("bc"));
    const std::vector<std::uint8_t> first = xof.squeeze(32);
    CHECK_BYTES(first,
                test_util::from_hex("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"));
    CHECK_THROWS_AS(xof.update(as_bytes("x")), std::logic_error);

    shake128 empty;
    const std::vector<std::uint8_t> part = empty.squeeze(32);
    const std::vector<std::uint8_t> rest = empty.squeeze(32);
    std::vector<std::uint8_t> joined = part;
    joined.insert(joined.end(), rest.begin(), rest.end());
    CHECK_BYTES(joined,
                test_util::from_hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
                                    "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"));
    CHECK_BYTES(empty.squeeze(0), std::vector<std::uint8_t>{});
}

void test_shake256() {
    shake256 xof;
    xof.update(as_bytes("abc"));
    const std::vector<std::uint8_t> out = xof.squeeze(64);
    CHECK_BYTES(out,
                test_util::from_hex("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
                                    "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"));

    shake256 empty;
    const std::vector<std::uint8_t> whole = empty.squeeze(64);
    CHECK_BYTES(whole,
                test_util::from_hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                                    "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"));
}

// Multi-block squeezes must equal one long squeeze.
void test_multi_block_squeeze() {
    for (int variant = 0; variant < 2; ++variant) {
        std::vector<std::uint8_t> message(200, static_cast<std::uint8_t>(variant + 1));
        shake128 a;
        a.update(message);
        std::vector<std::uint8_t> piecewise;
        for (std::size_t i = 0; i < 10; ++i) {
            const std::vector<std::uint8_t> part = a.squeeze(100);
            piecewise.insert(piecewise.end(), part.begin(), part.end());
        }
        shake128 b;
        b.update(message);
        CHECK_BYTES(piecewise, b.squeeze(1000));

        shake256 c;
        c.update(message);
        std::vector<std::uint8_t> piecewise256;
        for (std::size_t i = 0; i < 7; ++i) {
            const std::vector<std::uint8_t> part = c.squeeze(91);
            piecewise256.insert(piecewise256.end(), part.begin(), part.end());
        }
        shake256 d;
        d.update(message);
        CHECK_BYTES(piecewise256, d.squeeze(637));
    }
}

void test_incremental_matches_oneshot() {
    std::vector<std::uint8_t> message(500);
    for (std::size_t i = 0; i < message.size(); ++i) {
        message[i] = static_cast<std::uint8_t>((i * 53 + 17) & 0xFF);
    }
    for (std::size_t chunk : {std::size_t{1}, std::size_t{13}, std::size_t{72}, std::size_t{136}, std::size_t{200}}) {
        sha3_256 h256;
        sha3_384 h384;
        sha3_512 h512;
        for (std::size_t offset = 0; offset < message.size(); offset += chunk) {
            const std::size_t take = std::min<std::size_t>(chunk, message.size() - offset);
            const std::span<const std::uint8_t> slice(message.data() + offset, take);
            h256.update(slice);
            h384.update(slice);
            h512.update(slice);
        }
        const sha3_256_digest got256 = h256.finish();
        const sha3_384_digest got384 = h384.finish();
        const sha3_512_digest got512 = h512.finish();
        const sha3_256_digest want256 = sha3_256::hash(message);
        const sha3_384_digest want384 = sha3_384::hash(message);
        const sha3_512_digest want512 = sha3_512::hash(message);
        CHECK(std::equal(got256.begin(), got256.end(), want256.begin()));
        CHECK(std::equal(got384.begin(), got384.end(), want384.begin()));
        CHECK(std::equal(got512.begin(), got512.end(), want512.begin()));
    }
}

void test_state_machine() {
    sha3_256 h;
    h.update(as_bytes("abc"));
    const sha3_256_digest first = h.finish();
    const sha3_256_digest second = h.finish();
    CHECK(std::equal(first.begin(), first.end(), second.begin()));
    CHECK_THROWS_AS(h.update({}), std::logic_error);

    sha3_384 h384;
    (void)h384.finish();
    CHECK_THROWS_AS(h384.update({}), std::logic_error);

    sha3_512 h512;
    (void)h512.finish();
    CHECK_THROWS_AS(h512.update({}), std::logic_error);
}

}  // namespace

int main() {
    test_sha3_256();
    test_sha3_384();
    test_sha3_512();
    test_shake128();
    test_shake256();
    test_multi_block_squeeze();
    test_incremental_matches_oneshot();
    test_state_machine();
    return test_util::finish("crypto_sha3");
}

