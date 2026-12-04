#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include <crypto_static_lib/ed448.h>

#include "test_util.h"

namespace {

using crypto_static_lib::ed448_public_key;
using crypto_static_lib::ed448_public_key_from_seed;
using crypto_static_lib::ed448_seed;
using crypto_static_lib::ed448_sign;
using crypto_static_lib::ed448_signature;
using crypto_static_lib::ed448_verify;

template <std::size_t N>
std::array<std::uint8_t, N> array_from(const char* hex) {
    const auto bytes = test_util::from_hex(hex);
    std::array<std::uint8_t, N> out{};
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

// RFC 8032 section 7.4, blank message.
void test_rfc8032_blank() {
    const ed448_seed seed = array_from<57>(
        "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3"
        "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b");
    const ed448_public_key expected_public = array_from<57>(
        "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
        "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180");
    const ed448_signature expected_signature = array_from<114>(
        "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f"
        "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a"
        "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db"
        "b61149f05a7363268c71d95808ff2e652600");

    CHECK_BYTES(ed448_public_key_from_seed(seed), expected_public);
    const ed448_signature signature = ed448_sign(seed, {});
    CHECK_BYTES(signature, expected_signature);
    CHECK(ed448_verify(expected_public, {}, expected_signature));
}

// RFC 8032 section 7.4, one-octet message.
void test_rfc8032_one_byte() {
    const ed448_seed seed = array_from<57>(
        "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a"
        "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e");
    const ed448_public_key expected_public = array_from<57>(
        "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086"
        "6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480");
    const ed448_signature expected_signature = array_from<114>(
        "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435"
        "2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb"
        "cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f"
        "f3348ab21aa4adafd1d234441cf807c03a00");

    const std::array<std::uint8_t, 1> message = {0x03};
    CHECK_BYTES(ed448_public_key_from_seed(seed), expected_public);
    CHECK_BYTES(ed448_sign(seed, message), expected_signature);
    CHECK(ed448_verify(expected_public, message, expected_signature));
}

void test_context_round_trip() {
    const ed448_seed seed = array_from<57>(
        "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a"
        "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e");
    const ed448_public_key public_key = ed448_public_key_from_seed(seed);
    const std::vector<std::uint8_t> message = {'h', 'i'};
    const std::vector<std::uint8_t> context = {'c', 't', 'x'};

    const ed448_signature signature = ed448_sign(seed, message, context);
    CHECK(ed448_verify(public_key, message, signature, context));
    CHECK(!ed448_verify(public_key, message, signature, {}));

    const std::vector<std::uint8_t> wrong = {'n', 'o'};
    CHECK(!ed448_verify(public_key, wrong, signature, context));
}

void test_rejects_tampering() {
    const ed448_seed seed = array_from<57>(
        "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3"
        "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b");
    const ed448_public_key public_key = ed448_public_key_from_seed(seed);
    const std::vector<std::uint8_t> message = {'o', 'k'};
    ed448_signature signature = ed448_sign(seed, message);
    CHECK(ed448_verify(public_key, message, signature));

    signature[0] ^= 0x01;
    CHECK(!ed448_verify(public_key, message, signature));

    ed448_signature out_of_range = ed448_sign(seed, message);
    const auto order = test_util::from_hex(
        "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7cffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffff3f");
    CHECK(order.size() == 56);
    std::copy(order.begin(), order.end(), out_of_range.begin() + 57);
    CHECK(!ed448_verify(public_key, message, out_of_range));

    // RFC 8032 section 5.2.7: S is 57 bytes; a nonzero 57th octet means S >= L.
    ed448_signature high_octet = ed448_sign(seed, message);
    high_octet[113] = 0x01;
    CHECK(!ed448_verify(public_key, message, high_octet));
}

}  // namespace

int main() {
    test_rfc8032_blank();
    test_rfc8032_one_byte();
    test_context_round_trip();
    test_rejects_tampering();
    return test_util::finish("crypto_ed448");
}
