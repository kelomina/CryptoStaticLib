#include "test_util.h"

#include <crypto_static_lib/aes.h>

#include <array>
#include <span>
#include <vector>

namespace {

using namespace crypto_static_lib;

std::vector<std::uint8_t> bytes_of(const aes_block& block) {
    return std::vector<std::uint8_t>(block.begin(), block.end());
}

aes256_key key_from(std::string_view hex) {
    const std::vector<std::uint8_t> raw = test_util::from_hex(hex);
    aes256_key key{};
    std::copy(raw.begin(), raw.end(), key.begin());
    return key;
}

std::array<std::uint8_t, 16> block_from(std::string_view hex) {
    const std::vector<std::uint8_t> raw = test_util::from_hex(hex);
    std::array<std::uint8_t, 16> block{};
    std::copy(raw.begin(), raw.end(), block.begin());
    return block;
}

// FIPS 197 Appendix C.3.
struct c3_case {
    const char* key;
    const char* plaintext;
    const char* ciphertext;
    const char* label;
};

constexpr c3_case kCases[] = {
    {
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "00112233445566778899aabbccddeeff",
        "8ea2b7ca516745bfeafc49904b496089",
        "C.3 AES-256",
    },
};

void test_official_vectors() {
    for (const c3_case& item : kCases) {
        const aes256_key key = key_from(item.key);
        const std::array<std::uint8_t, 16> plain = block_from(item.plaintext);
        const std::array<std::uint8_t, 16> expected = block_from(item.ciphertext);

        const aes_block cipher = aes256_encrypt_block(key, plain);
        CHECK_BYTES(bytes_of(cipher), std::vector<std::uint8_t>(expected.begin(), expected.end()));

        const aes_block back = aes256_decrypt_block(key, cipher);
        CHECK_BYTES(bytes_of(back), std::vector<std::uint8_t>(plain.begin(), plain.end()));
    }
}

void test_roundtrip_many_keys() {
    for (int seed = 0; seed < 16; ++seed) {
        aes256_key key{};
        for (std::size_t i = 0; i < key.size(); ++i) {
            key[i] = static_cast<std::uint8_t>((i * 17 + seed * 29) & 0xFF);
        }
        std::array<std::uint8_t, 16> plain{};
        for (std::size_t i = 0; i < plain.size(); ++i) {
            plain[i] = static_cast<std::uint8_t>((i * 31 + seed * 7 + 3) & 0xFF);
        }
        const aes_block cipher = aes256_encrypt_block(key, plain);
        const aes_block back = aes256_decrypt_block(key, cipher);
        CHECK_BYTES(bytes_of(back), bytes_of(plain));
    }
}

void test_known_single_bit_change() {
    // One-bit plaintext change must flip the full ciphertext block (avalanche sanity).
    const aes256_key key = key_from("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    std::array<std::uint8_t, 16> a{};
    std::array<std::uint8_t, 16> b{};
    b[0] = 0x01;
    const aes_block ca = aes256_encrypt_block(key, a);
    const aes_block cb = aes256_encrypt_block(key, b);
    std::size_t differing = 0;
    for (std::size_t i = 0; i < ca.size(); ++i) {
        differing += (ca[i] != cb[i]) ? 1u : 0u;
    }
    CHECK(differing >= 12);
}

}  // namespace

int main() {
    test_official_vectors();
    test_roundtrip_many_keys();
    test_known_single_bit_change();
    return test_util::finish("crypto_aes_block");
}

