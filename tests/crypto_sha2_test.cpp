#include "test_util.h"

#include <crypto_static_lib/sha2.h>

#include <span>
#include <string>
#include <vector>

namespace {

using namespace crypto_static_lib;

std::vector<std::uint8_t> as_bytes(std::string_view text) {
    return std::vector<std::uint8_t>(text.begin(), text.end());
}

std::vector<std::uint8_t> digest_vec(const sha256_digest& d) { return {d.begin(), d.end()}; }
std::vector<std::uint8_t> digest_vec(const sha384_digest& d) { return {d.begin(), d.end()}; }
std::vector<std::uint8_t> digest_vec(const sha512_digest& d) { return {d.begin(), d.end()}; }

void test_sha256_vectors() {
    CHECK_BYTES(digest_vec(sha256::hash(as_bytes("abc"))),
                test_util::from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK_BYTES(digest_vec(sha256::hash(as_bytes(
                    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))),
                test_util::from_hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    CHECK_BYTES(digest_vec(sha256::hash({})),
                test_util::from_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
}

void test_sha384_vectors() {
    CHECK_BYTES(digest_vec(sha384::hash(as_bytes("abc"))),
                test_util::from_hex("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                                    "8086072ba1e7cc2358baeca134c825a7"));
    CHECK_BYTES(digest_vec(sha384::hash(as_bytes(
                    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                    "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"))),
                test_util::from_hex("09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712"
                                    "fcc7c71a557e2db966c3e9fa91746039"));
}

void test_sha512_vectors() {
    CHECK_BYTES(digest_vec(sha512::hash(as_bytes("abc"))),
                test_util::from_hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                                    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
    CHECK_BYTES(digest_vec(sha512::hash(as_bytes(
                    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                    "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"))),
                test_util::from_hex("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
                                    "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"));
}

void test_million_a() {
    std::vector<std::uint8_t> block(1000, 'a');
    sha256 h256;
    sha384 h384;
    sha512 h512;
    for (int i = 0; i < 1000; ++i) {
        h256.update(block);
        h384.update(block);
        h512.update(block);
    }
    CHECK_BYTES(digest_vec(h256.finish()),
                test_util::from_hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    CHECK_BYTES(digest_vec(h384.finish()),
                test_util::from_hex("9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b"
                                    "07b8b3dc38ecc4ebae97ddd87f3d8985"));
    CHECK_BYTES(digest_vec(h512.finish()),
                test_util::from_hex("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
                                    "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"));
}

void test_incremental_matches_oneshot() {
    std::vector<std::uint8_t> message(1000);
    for (std::size_t i = 0; i < message.size(); ++i) {
        message[i] = static_cast<std::uint8_t>((i * 29 + 7) & 0xFF);
    }
    for (std::size_t chunk : {std::size_t{1}, std::size_t{7}, std::size_t{64}, std::size_t{127}, std::size_t{333}}) {
        sha256 h256;
        sha384 h384;
        sha512 h512;
        for (std::size_t offset = 0; offset < message.size(); offset += chunk) {
            const std::size_t take = std::min<std::size_t>(chunk, message.size() - offset);
            const std::span<const std::uint8_t> slice(message.data() + offset, take);
            h256.update(slice);
            h384.update(slice);
            h512.update(slice);
        }
        CHECK_BYTES(digest_vec(h256.finish()), digest_vec(sha256::hash(message)));
        CHECK_BYTES(digest_vec(h384.finish()), digest_vec(sha384::hash(message)));
        CHECK_BYTES(digest_vec(h512.finish()), digest_vec(sha512::hash(message)));
    }
}

void test_state_machine() {
    sha256 h256;
    h256.update(as_bytes("abc"));
    const sha256_digest first = h256.finish();
    CHECK_BYTES(digest_vec(h256.finish()), digest_vec(first));
    CHECK_THROWS_AS(h256.update(as_bytes("x")), std::logic_error);

    sha384 h384;
    (void)h384.finish();
    CHECK_THROWS_AS(h384.update({}), std::logic_error);

    sha512 h512;
    (void)h512.finish();
    CHECK_THROWS_AS(h512.update({}), std::logic_error);
}

}  // namespace

int main() {
    test_sha256_vectors();
    test_sha384_vectors();
    test_sha512_vectors();
    test_million_a();
    test_incremental_matches_oneshot();
    test_state_machine();
    return test_util::finish("crypto_sha2");
}
