#include <cstdint>
#include <vector>

#include <crypto_static_lib/error.h>
#include <crypto_static_lib/x25519.h>

#include "test_util.h"

namespace {

using crypto_static_lib::x25519;
using crypto_static_lib::x25519_key;
using crypto_static_lib::x25519_public_key;

x25519_key key_from(const char* hex) {
    const auto bytes = test_util::from_hex(hex);
    x25519_key key{};
    std::copy(bytes.begin(), bytes.end(), key.begin());
    return key;
}

// RFC 7748 section 5.2.
void test_rfc7748_vectors() {
    const x25519_key scalar = key_from(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    const x25519_key u = key_from(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    const x25519_key expected = key_from(
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    CHECK_BYTES(x25519(scalar, u), expected);

    const x25519_key scalar2 = key_from(
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    const x25519_key u2 = key_from(
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    const x25519_key expected2 = key_from(
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    CHECK_BYTES(x25519(scalar2, u2), expected2);
}

void test_iterated_vector() {
    const x25519_key initial = key_from(
        "0900000000000000000000000000000000000000000000000000000000000000");
    const x25519_key expected = key_from(
        "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    CHECK_BYTES(x25519(initial, initial), expected);
}

void test_ecdh_agreement() {
    const x25519_key alice_secret = key_from(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const x25519_key bob_secret = key_from(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    const x25519_key alice_public = x25519_public_key(alice_secret);
    const x25519_key bob_public = x25519_public_key(bob_secret);
    CHECK_BYTES(alice_public, key_from(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    CHECK_BYTES(bob_public, key_from(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    const x25519_key shared_alice = x25519(alice_secret, bob_public);
    const x25519_key shared_bob = x25519(bob_secret, alice_public);
    CHECK_BYTES(shared_alice, shared_bob);
    CHECK_BYTES(shared_alice, key_from(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
}

void test_low_order_rejected() {
    const x25519_key secret = key_from(
        "0900000000000000000000000000000000000000000000000000000000000000");
    const x25519_key zero{};
    CHECK_THROWS_AS(x25519(secret, zero), crypto_static_lib::crypto_error);
}

}  // namespace

int main() {
    test_rfc7748_vectors();
    test_iterated_vector();
    test_ecdh_agreement();
    test_low_order_rejected();
    return test_util::finish("crypto_x25519");
}
