#include <algorithm>
#include <cstdint>

#include <crypto_static_lib/error.h>
#include <crypto_static_lib/x448.h>

#include "test_util.h"

namespace {

using crypto_static_lib::x448;
using crypto_static_lib::x448_key;
using crypto_static_lib::x448_public_key;

x448_key key_from(const char* hex) {
    const auto bytes = test_util::from_hex(hex);
    x448_key key{};
    std::copy(bytes.begin(), bytes.end(), key.begin());
    return key;
}

// RFC 7748 section 5.2.
void test_rfc7748_vectors() {
    const x448_key scalar = key_from(
        "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121"
        "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3");
    const x448_key u = key_from(
        "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9"
        "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086");
    const x448_key expected = key_from(
        "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f"
        "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f");
    CHECK_BYTES(x448(scalar, u), expected);

    const x448_key scalar2 = key_from(
        "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5"
        "38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f");
    const x448_key u2 = key_from(
        "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b"
        "165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db");
    const x448_key expected2 = key_from(
        "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7"
        "ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d");
    CHECK_BYTES(x448(scalar2, u2), expected2);
}

void test_iterated_vector() {
    x448_key initial{};
    initial[0] = 5;
    const x448_key expected = key_from(
        "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a"
        "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113");
    CHECK_BYTES(x448(initial, initial), expected);
}

void test_ecdh_agreement() {
    x448_key alice_secret{};
    x448_key bob_secret{};
    for (std::size_t i = 0; i < 56; ++i) {
        alice_secret[i] = static_cast<std::uint8_t>(i);
        bob_secret[i] = static_cast<std::uint8_t>(i + 56);
    }
    const x448_key alice_public = x448_public_key(alice_secret);
    const x448_key bob_public = x448_public_key(bob_secret);
    CHECK_BYTES(alice_public, key_from(
        "3c6fd1d02960e0d9e93308fc65736141c30db307977f81b7b10996e51e53f57"
        "3e5c86621205ff491209d3b7cd7933428177ba4defae14dc1"));
    CHECK_BYTES(bob_public, key_from(
        "0ed67b03d17aeb25a19d66518441e746220d612819248cbf65a7d05d1513ff15"
        "032bad4a001434aef7354ebcc4f9ed6708e484ea8bb645a9"));
    CHECK_BYTES(x448(alice_secret, bob_public), x448(bob_secret, alice_public));
    CHECK_BYTES(x448(alice_secret, bob_public), key_from(
        "a0d671860a4edfa81ba07bd639e3952857b3c23d3707a57a8388eb846f8280e6"
        "21776a93074dfc076e7a8a3ffe038609a582b8e0f2327b84"));
}

void test_low_order_rejected() {
    x448_key secret{};
    secret[0] = 5;
    const x448_key zero{};
    CHECK_THROWS_AS(x448(secret, zero), crypto_static_lib::crypto_error);
}

}  // namespace

int main() {
    test_rfc7748_vectors();
    test_iterated_vector();
    test_ecdh_agreement();
    test_low_order_rejected();
    return test_util::finish("crypto_x448");
}
