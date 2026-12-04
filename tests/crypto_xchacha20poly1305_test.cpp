#include "test_util.h"

#include <crypto_static_lib/chacha20poly1305.h>

#include <array>
#include <span>
#include <string>
#include <vector>

#include "chacha20poly1305_internal.h"
#include "vectors/xchacha.inc"

namespace {

using namespace crypto_static_lib;

std::array<std::uint8_t, 32> key_from(std::string_view hex) {
    std::array<std::uint8_t, 32> key{};
    const std::vector<std::uint8_t> raw = test_util::from_hex(hex);
    std::copy(raw.begin(), raw.end(), key.begin());
    return key;
}

std::array<std::uint8_t, 24> xnonce_from(std::string_view hex) {
    std::array<std::uint8_t, 24> nonce{};
    const std::vector<std::uint8_t> raw = test_util::from_hex(hex);
    std::copy(raw.begin(), raw.end(), nonce.begin());
    return nonce;
}


// RFC 8439 section 2.4.2 ChaCha20 block function.
void test_chacha20_block_vector() {
    const std::array<std::uint8_t, 32> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    const std::array<std::uint8_t, 12> nonce = {0x00, 0x00, 0x00, 0x09, 0x00, 0x00,
                                                0x00, 0x4a, 0x00, 0x00, 0x00, 0x00};
    std::array<std::uint8_t, 64> block{};
    detail::chacha20_keystream_block(key.data(), 1, nonce.data(), block.data());
    const std::vector<std::uint8_t> expected = test_util::from_hex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
    CHECK_BYTES(block, expected);
}

// RFC 8439 section 2.5.2 Poly1305 tag.
void test_poly1305_vector() {
    const std::array<std::uint8_t, 32> key = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b,
    };
    const std::string message =
        "Cryptographic Forum Research Group";
    std::uint8_t tag[16] = {};
    detail::poly1305_oneshot(key.data(),
                             std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(message.data()),
                                                           message.size()),
                             tag);
    CHECK_BYTES(std::span<const std::uint8_t>(tag, 16), test_util::from_hex("a8061dc1305136c6c22b8baf0c0127a9"));
}

// RFC 8439 section 2.8.2 AEAD (IETF nonce) cross-check of the shared core.
void test_chacha20poly1305_rfc8439() {
    const std::array<std::uint8_t, 32> key = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    };
    const std::array<std::uint8_t, 12> nonce = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41,
                                                0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    const std::vector<std::uint8_t> aad = test_util::from_hex("50515253c0c1c2c3c4c5c6c7");
    const std::string text =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    const std::vector<std::uint8_t> plain(text.begin(), text.end());

    const std::vector<std::uint8_t> expected = test_util::from_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
        "1ae10b594f09e26a7e902ecbd0600691");

    CHECK_BYTES(detail::chacha20poly1305_seal(key.data(), nonce, plain, aad), expected);
    CHECK_BYTES(detail::chacha20poly1305_open(key.data(), nonce, expected, aad), plain);
}

// draft-irtf-cfrg-xchacha-03 section A.3.
void test_xchacha_official() {
    const std::array<std::uint8_t, 32> key = key_from(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const std::array<std::uint8_t, 24> nonce = xnonce_from("404142434445464748494a4b4c4d4e4f5051525354555657");
    const std::vector<std::uint8_t> aad = test_util::from_hex("50515253c0c1c2c3c4c5c6c7");
    const std::vector<std::uint8_t> plain = test_util::from_hex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a20496620492063"
        "6f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
        "637265656e20776f756c642062652069742e");
    const std::vector<std::uint8_t> expected = test_util::from_hex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e"
        "c0875924c1c7987947deafd8780acf49");

    CHECK_BYTES(xchacha20poly1305_seal(key, nonce, plain, aad), expected);
    CHECK_BYTES(xchacha20poly1305_open(key, nonce, expected, aad), plain);
}

void test_xchacha_generated() {
    for (std::size_t i = 0; i < test_vectors::xchacha_count; ++i) {
        const auto& item = test_vectors::xchacha_cases[i];
        const std::array<std::uint8_t, 32> key = key_from(item.key);
        const std::array<std::uint8_t, 24> nonce = xnonce_from(item.nonce);
        const std::vector<std::uint8_t> aad = test_util::from_hex(item.aad);
        const std::vector<std::uint8_t> plain = test_util::from_hex(item.plaintext);
        std::vector<std::uint8_t> expected = test_util::from_hex(item.ciphertext);
        const std::vector<std::uint8_t> tag = test_util::from_hex(item.tag);
        expected.insert(expected.end(), tag.begin(), tag.end());

        CHECK_BYTES(xchacha20poly1305_seal(key, nonce, plain, aad), expected);
        CHECK_BYTES(xchacha20poly1305_open(key, nonce, expected, aad), plain);
    }
}

void test_xchacha_errors() {
    const std::array<std::uint8_t, 32> key{};
    const std::array<std::uint8_t, 24> nonce{};
    const std::vector<std::uint8_t> sealed = xchacha20poly1305_seal(key, nonce, {}, {});
    CHECK_EQ(sealed.size(), std::size_t{16});
    CHECK(xchacha20poly1305_open(key, nonce, sealed, {}).empty());

    CHECK_THROWS_AS(xchacha20poly1305_open(key, nonce, std::vector<std::uint8_t>(15), {}), std::invalid_argument);

    std::vector<std::uint8_t> tampered = sealed;
    tampered[0] ^= 0x01;
    CHECK_THROWS_AS(xchacha20poly1305_open(key, nonce, tampered, {}), crypto_error);

    const std::vector<std::uint8_t> text = {1, 2, 3, 4, 5};
    std::vector<std::uint8_t> body = xchacha20poly1305_seal(key, nonce, text, {});
    body[2] ^= 0x80;
    CHECK_THROWS_AS(xchacha20poly1305_open(key, nonce, body, {}), crypto_error);

    std::vector<std::uint8_t> body2 = xchacha20poly1305_seal(key, nonce, text, {});
    const std::vector<std::uint8_t> other_aad = {9};
    CHECK_THROWS_AS(xchacha20poly1305_open(key, nonce, body2, other_aad), crypto_error);

}

// RFC 8439 section 2.4.2 ChaCha20 stream encryption.
void test_chacha20_stream_rfc8439() {
    const std::array<std::uint8_t, 32> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    const std::array<std::uint8_t, 12> nonce = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                                0x00, 0x4a, 0x00, 0x00, 0x00, 0x00};
    const std::string text =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    const std::vector<std::uint8_t> plain(text.begin(), text.end());
    const std::vector<std::uint8_t> expected = test_util::from_hex(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d");

    CHECK_BYTES(chacha20_xcrypt(key, nonce, 1, plain), expected);
    CHECK_BYTES(chacha20_xcrypt(key, nonce, 1, expected), plain);
}

void test_chacha20_stream_boundaries() {
    const chacha20_key key{};
    const std::array<std::uint8_t, 12> nonce{};
    const std::vector<std::uint8_t> data(64, 0x5A);
    CHECK(chacha20_xcrypt(key, nonce, 0, data) != chacha20_xcrypt(key, nonce, 1, data));
    CHECK(chacha20_xcrypt(key, nonce, 1, {}).empty());
    CHECK_EQ(chacha20_xcrypt(key, nonce, 0xFFFFFFFFu, data).size(), data.size());
    CHECK_THROWS_AS(chacha20_xcrypt(key, nonce, 0xFFFFFFFFu, std::vector<std::uint8_t>(65)),
                    std::invalid_argument);
}

// RFC 8439 section 2.8.2 AEAD exposed through the public API.
void test_chacha20poly1305_public_rfc8439() {
    const chacha20_key key = key_from(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const std::array<std::uint8_t, 12> nonce = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41,
                                                0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    const std::vector<std::uint8_t> aad = test_util::from_hex("50515253c0c1c2c3c4c5c6c7");
    const std::string text =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    const std::vector<std::uint8_t> plain(text.begin(), text.end());
    const std::vector<std::uint8_t> expected = test_util::from_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
        "1ae10b594f09e26a7e902ecbd0600691");

    CHECK_BYTES(chacha20poly1305_seal(key, nonce, plain, aad), expected);
    CHECK_BYTES(chacha20poly1305_open(key, nonce, expected, aad), plain);

    CHECK_THROWS_AS(chacha20poly1305_open(key, nonce, std::vector<std::uint8_t>(15), aad),
                    std::invalid_argument);
    std::vector<std::uint8_t> tampered = expected;
    tampered.back() ^= 0x01;
    CHECK_THROWS_AS(chacha20poly1305_open(key, nonce, tampered, aad), crypto_error);
    CHECK_THROWS_AS(chacha20poly1305_open(key, nonce, expected, test_util::from_hex("00")), crypto_error);
}

}  // namespace

int main() {
    test_chacha20_block_vector();
    test_poly1305_vector();
    test_chacha20poly1305_rfc8439();
    test_chacha20_stream_rfc8439();
    test_chacha20_stream_boundaries();
    test_chacha20poly1305_public_rfc8439();
    test_xchacha_official();
    test_xchacha_generated();
    test_xchacha_errors();
    return test_util::finish("crypto_xchacha20poly1305");
}


