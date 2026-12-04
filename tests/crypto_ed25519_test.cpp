#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <crypto_static_lib/ed25519.h>

#include "test_util.h"

namespace {

using crypto_static_lib::ed25519_public_key;
using crypto_static_lib::ed25519_public_key_from_seed;
using crypto_static_lib::ed25519_seed;
using crypto_static_lib::ed25519_sign;
using crypto_static_lib::ed25519_signature;
using crypto_static_lib::ed25519_verify;

template <std::size_t N>
std::array<std::uint8_t, N> array_from(const char* hex) {
    const auto bytes = test_util::from_hex(hex);
    std::array<std::uint8_t, N> out{};
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

// RFC 8032 section 7.1 test 1 (empty message).
void test_rfc8032_empty() {
    const ed25519_seed seed = array_from<32>(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const ed25519_public_key expected_public = array_from<32>(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const ed25519_signature expected_signature = array_from<64>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

    CHECK_BYTES(ed25519_public_key_from_seed(seed), expected_public);
    const ed25519_signature signature = ed25519_sign(seed, {});
    CHECK_BYTES(signature, expected_signature);
    CHECK(ed25519_verify(expected_public, {}, expected_signature));
}

// RFC 8032 section 7.1 test 2 (one-byte message).
void test_rfc8032_one_byte() {
    const ed25519_seed seed = array_from<32>(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    const ed25519_public_key expected_public = array_from<32>(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    const ed25519_signature expected_signature = array_from<64>(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    const std::array<std::uint8_t, 1> message = {0x72};

    CHECK_BYTES(ed25519_public_key_from_seed(seed), expected_public);
    const ed25519_signature signature = ed25519_sign(seed, message);
    CHECK_BYTES(signature, expected_signature);
    CHECK(ed25519_verify(expected_public, message, expected_signature));
}

// RFC 8032 section 7.1 test 3 (two-byte message).
void test_rfc8032_two_bytes() {
    const ed25519_seed seed = array_from<32>(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    const ed25519_public_key expected_public = array_from<32>(
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    const ed25519_signature expected_signature = array_from<64>(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    const std::array<std::uint8_t, 2> message = {0xaf, 0x82};

    CHECK_BYTES(ed25519_public_key_from_seed(seed), expected_public);
    CHECK_BYTES(ed25519_sign(seed, message), expected_signature);
    CHECK(ed25519_verify(expected_public, message, expected_signature));
}

void test_rejects_tampering() {
    const ed25519_seed seed = array_from<32>(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const ed25519_public_key public_key = ed25519_public_key_from_seed(seed);
    const std::vector<std::uint8_t> message = {'o', 'k'};
    ed25519_signature signature = ed25519_sign(seed, message);

    CHECK(ed25519_verify(public_key, message, signature));
    const std::vector<std::uint8_t> wrong = {'n', 'o'};
    CHECK(!ed25519_verify(public_key, wrong, signature));

    signature[0] ^= 0x01;
    CHECK(!ed25519_verify(public_key, message, signature));

    // Set S to the group order, which is non-canonical.
    ed25519_signature out_of_range = ed25519_sign(seed, message);
    const auto order = test_util::from_hex(
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    std::copy(order.begin(), order.end(), out_of_range.begin() + 32);
    CHECK(!ed25519_verify(public_key, message, out_of_range));
}

}  // namespace

int main() {
    test_rfc8032_empty();
    test_rfc8032_one_byte();
    test_rfc8032_two_bytes();
    test_rejects_tampering();
    return test_util::finish("crypto_ed25519");
}
