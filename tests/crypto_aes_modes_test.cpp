#include "test_util.h"

#include <crypto_static_lib/aes.h>

#include "vectors/aes-cfb8.inc"
#include "vectors/aes-xts.inc"

#include <array>
#include <span>
#include <string>
#include <vector>

namespace {

using namespace crypto_static_lib;

aes256_key key_from(std::string_view hex) {
    aes256_key key{};
    const std::vector<std::uint8_t> raw = test_util::from_hex(hex);
    std::copy(raw.begin(), raw.end(), key.begin());
    return key;
}

std::vector<std::uint8_t> bytes(std::string_view hex) {
    return test_util::from_hex(hex);
}

std::array<std::uint8_t, 16> block256(std::string_view hex) {
    std::array<std::uint8_t, 16> out{};
    const std::vector<std::uint8_t> raw = test_util::from_hex(hex);
    std::copy(raw.begin(), raw.end(), out.begin());
    return out;
}

const char* kKey256 = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
const char* kPlain16 = "6bc1bee22e409f96e93d7e117393172a";
const char* kPlain32 = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51";
const char* kPlain48 = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                       "30c81c46a35ce411e5fbc1191a0a52ef";
const char* kPlain64 = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                       "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";

// SP 800-38A F.1.5 ECB-AES256.Encrypt
void test_ecb() {
    const aes256_key key = key_from(kKey256);
    const std::vector<std::uint8_t> plain = bytes(kPlain64);
    const std::vector<std::uint8_t> expected = bytes(
        "f3eed1bdb5d2a03c064b5a7e3db181f8"
        "591ccb10d410ed26dc5ba74a31362870"
        "b6ed21b99ca6f4f9f153e7b1beafed1d"
        "23304b7a39f9f3ff067d8d8f9e24ecc7");
    CHECK_BYTES(aes256_ecb_encrypt(key, plain), expected);
    CHECK_BYTES(aes256_ecb_decrypt(key, expected), plain);
    CHECK(aes256_ecb_encrypt(key, {}).empty());
    CHECK(aes256_ecb_decrypt(key, {}).empty());
    CHECK_THROWS_AS(aes256_ecb_encrypt(key, std::span<const std::uint8_t>(plain).first(17)),
                    std::invalid_argument);
}

// SP 800-38A F.2.5 CBC-AES256.Encrypt, plus PKCS#7 tail block.
void test_cbc() {
    const aes256_key key = key_from(kKey256);
    const std::array<std::uint8_t, 16> iv = block256("000102030405060708090a0b0c0d0e0f");
    const std::vector<std::uint8_t> plain = bytes(kPlain64);
    const std::vector<std::uint8_t> expected = bytes(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
        "9cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461"
        "b2eb05e2c39be9fcda6c19078c6a9d1b"
        "3f461796d6b0d6b2e0c2a72b4d80e644");
    CHECK_BYTES(aes256_cbc_encrypt(key, iv, plain), expected);
    CHECK_BYTES(aes256_cbc_decrypt(key, iv, expected), plain);

    // Exact multiple of the block size still gains a full padding block.
    const std::vector<std::uint8_t> one_block = bytes(kPlain16);
    const std::vector<std::uint8_t> padded = aes256_cbc_encrypt(key, iv, one_block);
    CHECK_EQ(padded.size(), std::size_t{32});
    CHECK_BYTES(aes256_cbc_decrypt(key, iv, padded), one_block);

    // Empty plaintext encrypts to a single padding block.
    const std::vector<std::uint8_t> empty_plain = aes256_cbc_encrypt(key, iv, {});
    CHECK_EQ(empty_plain.size(), std::size_t{16});
    CHECK(aes256_cbc_decrypt(key, iv, empty_plain).empty());

    // Padding violations.
    std::vector<std::uint8_t> corrupted = expected;
    corrupted.back() = 0x00;
    CHECK_THROWS_AS(aes256_cbc_decrypt(key, iv, corrupted), crypto_error);
    corrupted = expected;
    corrupted.back() = 0x11;
    CHECK_THROWS_AS(aes256_cbc_decrypt(key, iv, corrupted), crypto_error);
    CHECK_THROWS_AS(aes256_cbc_decrypt(key, iv, {}), std::invalid_argument);
    CHECK_THROWS_AS(aes256_cbc_decrypt(key, iv, std::span<const std::uint8_t>(expected).first(15)),
                    std::invalid_argument);
}

// SP 800-38A F.5.5 CTR-AES256.Encrypt
void test_ctr() {
    const aes256_key key = key_from(kKey256);
    const std::array<std::uint8_t, 16> counter = block256("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    const std::vector<std::uint8_t> plain = bytes(kPlain64);
    const std::vector<std::uint8_t> expected = bytes(
        "601ec313775789a5b7a7f504bbf3d228"
        "f443e3ca4d62b59aca84e990cacaf5c5"
        "2b0930daa23de94ce87017ba2d84988d"
        "dfc9c58db67aada613c2dd08457941a6");
    CHECK_BYTES(aes256_ctr_xcrypt(key, counter, plain), expected);
    CHECK_BYTES(aes256_ctr_xcrypt(key, counter, expected), plain);
    CHECK(aes256_ctr_xcrypt(key, counter, {}).empty());

    // Partial final block.
    const std::vector<std::uint8_t> partial = bytes(kPlain48);
    const std::vector<std::uint8_t> partial_expected =
        bytes("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
              "2b0930daa23de94ce87017ba2d84988d");
    CHECK_BYTES(aes256_ctr_xcrypt(key, counter, partial), partial_expected);
    CHECK_BYTES(aes256_ctr_xcrypt(key, counter, partial_expected), partial);
}

// SP 800-38A F.4.5 OFB-AES256.Encrypt
void test_ofb() {
    const aes256_key key = key_from(kKey256);
    const std::array<std::uint8_t, 16> iv = block256("000102030405060708090a0b0c0d0e0f");
    const std::vector<std::uint8_t> plain = bytes(kPlain64);
    const std::vector<std::uint8_t> expected = bytes(
        "dc7e84bfda79164b7ecd8486985d3860"
        "4febdc6740d20b3ac88f6ad82a4fb08d"
        "71ab47a086e86eedf39d1c5bba97c408"
        "0126141d67f37be8538f5a8be740e484");
    CHECK_BYTES(aes256_ofb_xcrypt(key, iv, plain), expected);
    CHECK_BYTES(aes256_ofb_xcrypt(key, iv, expected), plain);
    CHECK(aes256_ofb_xcrypt(key, iv, {}).empty());
}

// SP 800-38A F.3.17 CFB128-AES256.Encrypt
void test_cfb128() {
    const aes256_key key = key_from(kKey256);
    const std::array<std::uint8_t, 16> iv = block256("000102030405060708090a0b0c0d0e0f");
    const std::vector<std::uint8_t> plain = bytes(kPlain64);
    const std::vector<std::uint8_t> expected = bytes(
        "dc7e84bfda79164b7ecd8486985d3860"
        "39ffed143b28b1c832113c6331e5407b"
        "df10132415e54b92a13ed0a8267ae2f9"
        "75a385741ab9cef82031623d55b1e471");
    CHECK_BYTES(aes256_cfb_encrypt(key, iv, plain, 128), expected);
    CHECK_BYTES(aes256_cfb_decrypt(key, iv, expected, 128), plain);
    CHECK_THROWS_AS(aes256_cfb_encrypt(key, iv, plain, 64), std::invalid_argument);
    CHECK_THROWS_AS(aes256_cfb_decrypt(key, iv, plain, 0), std::invalid_argument);
}

void test_cfb8_generated() {
    for (int seed = 0; seed < 8; ++seed) {
        aes256_key key{};
        for (std::size_t i = 0; i < key.size(); ++i) {
            key[i] = static_cast<std::uint8_t>((i * 13 + seed * 41 + 7) & 0xFF);
        }
        std::array<std::uint8_t, 16> iv{};
        for (std::size_t i = 0; i < iv.size(); ++i) {
            iv[i] = static_cast<std::uint8_t>((i * 29 + seed * 3 + 1) & 0xFF);
        }
        std::vector<std::uint8_t> plain(static_cast<std::size_t>(seed) * 7 + 1);
        for (std::size_t i = 0; i < plain.size(); ++i) {
            plain[i] = static_cast<std::uint8_t>((i * 11 + seed * 5 + 2) & 0xFF);
        }
        const std::vector<std::uint8_t> sealed = aes256_cfb_encrypt(key, iv, plain, 8);
        CHECK_EQ(sealed.size(), plain.size());
        CHECK_BYTES(aes256_cfb_decrypt(key, iv, sealed, 8), plain);
        CHECK(sealed != plain);
    }
}

void test_xts_generated() {
    aes256_key data_key{};
    aes256_key tweak_key{};
    for (std::size_t i = 0; i < 32; ++i) {
        data_key[i] = static_cast<std::uint8_t>(i);
        tweak_key[i] = static_cast<std::uint8_t>(255 - i);
    }
    const std::array<std::uint8_t, 16> tweak = block256("000102030405060708090a0b0c0d0e0f");

    for (std::size_t size : {std::size_t{16}, std::size_t{32}, std::size_t{48}, std::size_t{17}, std::size_t{33},
                             std::size_t{63}}) {
        std::vector<std::uint8_t> plain(size);
        for (std::size_t i = 0; i < size; ++i) {
            plain[i] = static_cast<std::uint8_t>((i * 7 + 3) & 0xFF);
        }
        const std::vector<std::uint8_t> sealed = aes256_xts_encrypt(data_key, tweak_key, tweak, plain);
        CHECK_EQ(sealed.size(), plain.size());
        CHECK_BYTES(aes256_xts_decrypt(data_key, tweak_key, tweak, sealed), plain);
        CHECK(sealed != plain);
    }

    const aes256_key same{};
    CHECK_THROWS_AS(aes256_xts_encrypt(same, same, tweak, std::vector<std::uint8_t>(16)), std::invalid_argument);
    CHECK_THROWS_AS(aes256_xts_encrypt(data_key, tweak_key, tweak, std::vector<std::uint8_t>(15)), std::invalid_argument);
    CHECK_THROWS_AS(aes256_xts_decrypt(data_key, tweak_key, tweak, std::vector<std::uint8_t>(15)), std::invalid_argument);
}

void test_cfb8_generated_vectors() {
    for (std::size_t i = 0; i < test_vectors::aes_cfb8_count; ++i) {
        const auto& item = test_vectors::aes_cfb8_cases[i];
        const aes256_key key = key_from(item.key);
        const std::array<std::uint8_t, 16> iv = block256(item.iv);
        const std::vector<std::uint8_t> plain = test_util::from_hex(item.plaintext);
        const std::vector<std::uint8_t> expected = test_util::from_hex(item.ciphertext);
        const std::vector<std::uint8_t> sealed = aes256_cfb_encrypt(key, iv, plain, 8);
        CHECK_BYTES(sealed, expected);
        CHECK_BYTES(aes256_cfb_decrypt(key, iv, sealed, 8), plain);
    }
}

void test_xts_generated_vectors() {
    for (std::size_t i = 0; i < test_vectors::aes_xts_count; ++i) {
        const auto& item = test_vectors::aes_xts_cases[i];
        const aes256_key data_key = key_from(item.data_key);
        const aes256_key tweak_key = key_from(item.tweak_key);
        const std::array<std::uint8_t, 16> tweak = block256(item.tweak);
        const std::vector<std::uint8_t> plain = test_util::from_hex(item.plaintext);
        const std::vector<std::uint8_t> expected = test_util::from_hex(item.ciphertext);
        const std::vector<std::uint8_t> sealed = aes256_xts_encrypt(data_key, tweak_key, tweak, plain);
        CHECK_BYTES(sealed, expected);
        CHECK_BYTES(aes256_xts_decrypt(data_key, tweak_key, tweak, sealed), plain);
    }
}

void test_ctr_overflow() {
    const aes256_key key = key_from(kKey256);
    std::array<std::uint8_t, 16> counter{};
    counter.fill(0xFF);
    CHECK_THROWS_AS(aes256_ctr_xcrypt(key, counter, std::vector<std::uint8_t>(17)), std::invalid_argument);
    // A single block at the maximum counter value is still legal.
    CHECK_EQ(aes256_ctr_xcrypt(key, counter, std::vector<std::uint8_t>(16)).size(), std::size_t{16});
}

void test_cfb128_partial_blocks() {
    const aes256_key key = key_from(kKey256);
    const std::array<std::uint8_t, 16> iv = block256("000102030405060708090a0b0c0d0e0f");
    for (std::size_t size : {std::size_t{17}, std::size_t{31}, std::size_t{33}, std::size_t{47}, std::size_t{63}}) {
        std::vector<std::uint8_t> plain(size);
        for (std::size_t i = 0; i < size; ++i) {
            plain[i] = static_cast<std::uint8_t>((i * 9 + 4) & 0xFF);
        }
        const std::vector<std::uint8_t> sealed = aes256_cfb_encrypt(key, iv, plain, 128);
        CHECK_EQ(sealed.size(), plain.size());
        CHECK_BYTES(aes256_cfb_decrypt(key, iv, sealed, 128), plain);

        // CFB is a stream mode: ciphertext for a partial final block is the prefix of
        // the ciphertext for the same data extended to a full block.
        std::vector<std::uint8_t> longer = plain;
        longer.resize((size + 15) / 16 * 16, 0xA5);
        const std::vector<std::uint8_t> full = aes256_cfb_encrypt(key, iv, longer, 128);
        CHECK_BYTES(sealed, std::span<const std::uint8_t>(full).first(size));
    }
}

void test_ctr_counter_boundaries() {
    const aes256_key key = key_from(kKey256);

    // A zero counter is legal as long as the range does not wrap.
    const std::array<std::uint8_t, 16> zero{};
    CHECK_EQ(aes256_ctr_xcrypt(key, zero, std::vector<std::uint8_t>(16)).size(), std::size_t{16});
    CHECK_EQ(aes256_ctr_xcrypt(key, zero, std::vector<std::uint8_t>(32)).size(), std::size_t{32});

    // counter = 2^128 - 2.
    std::array<std::uint8_t, 16> near_max{};
    near_max.fill(0xFF);
    near_max[15] = 0xFE;
    CHECK_EQ(aes256_ctr_xcrypt(key, near_max, std::vector<std::uint8_t>(32)).size(), std::size_t{32});
    CHECK_THROWS_AS(aes256_ctr_xcrypt(key, near_max, std::vector<std::uint8_t>(33)), std::invalid_argument);

    // counter = 2^128 - 1.
    std::array<std::uint8_t, 16> max{};
    max.fill(0xFF);
    CHECK_EQ(aes256_ctr_xcrypt(key, max, std::vector<std::uint8_t>(16)).size(), std::size_t{16});
    CHECK_THROWS_AS(aes256_ctr_xcrypt(key, max, std::vector<std::uint8_t>(17)), std::invalid_argument);
}

}  // namespace

int main() {
    test_ecb();
    test_cbc();
    test_ctr();
    test_ofb();
    test_cfb128();
    test_cfb8_generated();
    test_xts_generated();
    test_cfb8_generated_vectors();
    test_xts_generated_vectors();
    test_ctr_overflow();
    test_cfb128_partial_blocks();
    test_ctr_counter_boundaries();
    return test_util::finish("crypto_aes_modes");
}






