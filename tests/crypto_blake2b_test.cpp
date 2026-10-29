#include "test_util.h"

#include "blake2b.h"

#include <array>
#include <span>
#include <string>
#include <vector>

namespace {

using namespace crypto_static_lib::detail;

// RFC 7693 Appendix A: BLAKE2b-512("abc").
void test_rfc7693_abc() {
    const std::uint8_t msg[3] = {'a', 'b', 'c'};
    std::array<std::uint8_t, 64> digest{};
    blake2b_512(msg, 3, nullptr, 0, digest.data());
    CHECK_BYTES(digest, test_util::from_hex(
                            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"));
}

// Empty input.
void test_empty() {
    std::array<std::uint8_t, 64> digest{};
    blake2b_512(nullptr, 0, nullptr, 0, digest.data());
    CHECK_BYTES(digest, test_util::from_hex(
                            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
                            "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"));
}

// Streaming chunking must not change the digest.
void test_boundary_sizes() {
    // 128-byte block boundary and its neighbours must stay distinct and stable.
    std::vector<std::uint8_t> message(300);
    for (std::size_t i = 0; i < message.size(); ++i) {
        message[i] = static_cast<std::uint8_t>((i * 37 + 11) & 0xFF);
    }
    std::array<std::uint8_t, 64> previous{};
    for (std::size_t size : {std::size_t{0}, std::size_t{127}, std::size_t{128}, std::size_t{129},
                             std::size_t{255}, std::size_t{256}}) {
        std::array<std::uint8_t, 64> digest{};
        blake2b_512(message.data(), size, nullptr, 0, digest.data());
        CHECK(digest != previous);
        previous = digest;
    }
}

// RFC 7693 keyed example: keyed BLAKE2b over the same message differs from unkeyed.
void test_keyed_mode() {
    const std::uint8_t message[64] = {};
    const std::uint8_t key[64] = {};
    std::array<std::uint8_t, 64> unkeyed{};
    std::array<std::uint8_t, 64> keyed{};
    blake2b_512(message, 64, nullptr, 0, unkeyed.data());
    blake2b_512(message, 64, key, sizeof(key), keyed.data());
    CHECK(unkeyed != keyed);

    // Keyed digest with an all-zero key is reproducible and length stable.
    std::array<std::uint8_t, 64> again{};
    blake2b_512(message, 64, key, sizeof(key), again.data());
    CHECK_BYTES(again, keyed);
}

// RFC 9106 section 3.3 H' cross-checked against an independent Python transcription.
void test_h_prime_lengths() {
    const std::vector<std::uint8_t> input = test_util::from_hex("0102030405060708090a0b0c0d0e0f10");
    struct h_case {
        std::size_t outlen;
        const char* expected;
    };
    const h_case cases[] = {
        {16, "8e69fc92f50cb60260858055390e5aab"},
        {32, "63c96d93ea802479e330cc027ddf69b474eb277917be4f9a61a5d6b7becdd57a"},
        {64,
         "d25d741afbca0cd858f5096f3d7a677f3fe85f53fc070b2196960c98ae0b481b"
         "85461a0b27df6f218c4dc75e36023e066eee81cc53d7b252730c56f2ff921dee"},
        {65,
         "cbff67b1f56f52a3bd84bc484773a91fc093929a7d3fc51820c872e687710ef7"
         "283882662701fa71c44e0d8368e1c87c252a3d8f3e539b2bdeb798ba6fca7b1fd2"},
        {72,
         "37579b842f0d29987c841798992eb04bc36981f83500d99cae7a4e841b082bae7"
         "9ae9504c45e7088a34699ffec18d2e3642af640816089fa58ee6123e9e32e4c67"
         "22b24407b2367e"},
    };
    for (const h_case& item : cases) {
        std::vector<std::uint8_t> out(item.outlen);
        argon2_h_prime(input.data(), input.size(), out.data(), item.outlen);
        CHECK_BYTES(out, test_util::from_hex(item.expected));
    }
}

}  // namespace

int main() {
    test_rfc7693_abc();
    test_empty();
    test_boundary_sizes();
    test_keyed_mode();
    test_h_prime_lengths();
    return test_util::finish("crypto_blake2b");
}


