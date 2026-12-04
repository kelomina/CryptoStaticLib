#include "test_util.h"

#include <crypto_static_lib/aes.h>

#include <array>
#include <span>
#include <string>
#include <vector>

#include "vectors/aes-ccm.inc"
#include "vectors/gcm-short-tag.inc"

namespace {

using namespace crypto_static_lib;

aes256_key key_from(std::string_view hex) {
    aes256_key key{};
    const std::vector<std::uint8_t> raw = test_util::from_hex(hex);
    std::copy(raw.begin(), raw.end(), key.begin());
    return key;
}

std::array<std::uint8_t, 12> nonce_from(std::string_view hex) {
    std::array<std::uint8_t, 12> nonce{};
    const std::vector<std::uint8_t> raw = test_util::from_hex(hex);
    std::copy(raw.begin(), raw.end(), nonce.begin());
    return nonce;
}

std::vector<std::uint8_t> cat(const std::vector<std::uint8_t>& head, const std::vector<std::uint8_t>& tail) {
    std::vector<std::uint8_t> out = head;
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
}

std::size_t to_size(std::string_view text) {
    return static_cast<std::size_t>(std::stoul(std::string(text)));
}

// SP 800-38D Test Cases 13-16 (96-bit IV group).
void test_gcm_official() {
    struct gcm_case {
        const char* key;
        const char* nonce;
        const char* aad;
        const char* plaintext;
        const char* ciphertext;
        const char* tag;
    };
    const gcm_case cases[] = {
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b",
        },
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "00000000000000000000000000000000",
            "cea7403d4d606b6e074ec5d3baf39d18",
            "d0d1c8a799996bf0265b98b5d48ab919",
        },
        {
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
            "b094dac5d93471bdec1a502270e3cc6c",
        },
        {
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        },
    };

    for (const gcm_case& item : cases) {
        const aes256_key key = key_from(item.key);
        const auto nonce = nonce_from(item.nonce);
        const std::vector<std::uint8_t> aad = test_util::from_hex(item.aad);
        const std::vector<std::uint8_t> plain = test_util::from_hex(item.plaintext);
        const std::vector<std::uint8_t> expected = cat(test_util::from_hex(item.ciphertext),
                                                       test_util::from_hex(item.tag));

        const std::vector<std::uint8_t> sealed = aes256_gcm_seal(key, nonce, plain, aad, 16);
        CHECK_BYTES(sealed, expected);
        CHECK_BYTES(aes256_gcm_open(key, nonce, expected, aad, 16), plain);

        // Every single-bit tamper must be rejected.
        std::vector<std::uint8_t> tampered = expected;
        tampered.back() ^= 0x01;
        CHECK_THROWS_AS(aes256_gcm_open(key, nonce, tampered, aad, 16), crypto_error);
        if (!tampered.empty()) {
            tampered = expected;
            tampered.front() ^= 0x80;
            CHECK_THROWS_AS(aes256_gcm_open(key, nonce, tampered, aad, 16), crypto_error);
        }
    }

    const aes256_key key = key_from(cases[2].key);
    const auto nonce = nonce_from(cases[2].nonce);
    CHECK_THROWS_AS(aes256_gcm_seal(key, nonce, {}, {}, 11), std::invalid_argument);
    CHECK_THROWS_AS(aes256_gcm_seal(key, nonce, {}, {}, 17), std::invalid_argument);
    CHECK_THROWS_AS(aes256_gcm_open(key, nonce, std::vector<std::uint8_t>(15), {}, 16), std::invalid_argument);
    CHECK(aes256_gcm_open(key, nonce, aes256_gcm_seal(key, nonce, {}, {}, 16), {}, 16).empty());
}

void test_gcm_short_tags() {
    for (std::size_t i = 0; i < test_vectors::gcm_short_tag_count; ++i) {
        const auto& item = test_vectors::gcm_short_tag_cases[i];
        const aes256_key key = key_from(item.key);
        const auto nonce = nonce_from(item.nonce);
        const std::vector<std::uint8_t> aad = test_util::from_hex(item.aad);
        const std::vector<std::uint8_t> plain = test_util::from_hex(item.plaintext);
        const std::size_t tag_len = to_size(item.tag_len);
        const std::vector<std::uint8_t> expected =
            cat(test_util::from_hex(item.ciphertext), test_util::from_hex(item.tag));

        CHECK_BYTES(aes256_gcm_seal(key, nonce, plain, aad, tag_len), expected);
        CHECK_BYTES(aes256_gcm_open(key, nonce, expected, aad, tag_len), plain);

        std::vector<std::uint8_t> tampered = expected;
        tampered.back() ^= 0x01;
        CHECK_THROWS_AS(aes256_gcm_open(key, nonce, tampered, aad, tag_len), crypto_error);
    }
}

void test_ccm_generated() {
    for (std::size_t i = 0; i < test_vectors::aes_ccm_count; ++i) {
        const auto& item = test_vectors::aes_ccm_cases[i];
        const aes256_key key = key_from(item.key);
        const auto nonce = nonce_from(item.nonce);
        const std::vector<std::uint8_t> aad = test_util::from_hex(item.aad);
        const std::vector<std::uint8_t> plain = test_util::from_hex(item.plaintext);
        const std::size_t tag_len = to_size(item.tag_len);
        const std::vector<std::uint8_t> expected =
            cat(test_util::from_hex(item.ciphertext), test_util::from_hex(item.tag));

        CHECK_BYTES(aes256_ccm_seal(key, nonce, plain, aad, tag_len), expected);
        CHECK_BYTES(aes256_ccm_open(key, nonce, expected, aad, tag_len), plain);

        std::vector<std::uint8_t> tampered = expected;
        tampered.back() ^= 0x01;
        CHECK_THROWS_AS(aes256_ccm_open(key, nonce, tampered, aad, tag_len), crypto_error);
    }
}

void test_ccm_parameter_errors() {
    const aes256_key key{};
    const auto nonce = nonce_from("000000000000000000000000");
    const std::vector<std::uint8_t> plain(16, 0x5A);
    for (std::size_t bad : {std::size_t{0}, std::size_t{2}, std::size_t{3}, std::size_t{5}, std::size_t{17}}) {
        CHECK_THROWS_AS(aes256_ccm_seal(key, nonce, plain, {}, bad), std::invalid_argument);
    }
    const std::vector<std::uint8_t> sealed = aes256_ccm_seal(key, nonce, plain, {}, 16);
    CHECK_THROWS_AS(aes256_ccm_open(key, nonce, std::vector<std::uint8_t>(15), {}, 16), std::invalid_argument);
    // A truncated tag is shorter than tag_len -> invalid_argument; a corrupted body fails authentication.
    CHECK_THROWS_AS(aes256_ccm_open(key, nonce, std::span<const std::uint8_t>(sealed).first(15), {}, 16),
                    std::invalid_argument);
    std::vector<std::uint8_t> flipped = sealed;
    flipped[0] ^= 0xFF;
    CHECK_THROWS_AS(aes256_ccm_open(key, nonce, flipped, {}, 16), crypto_error);
    CHECK_EQ(aes256_ccm_seal(key, nonce, {}, {}, 16).size(), std::size_t{16});
    CHECK(aes256_ccm_open(key, nonce, aes256_ccm_seal(key, nonce, {}, {}, 16), {}, 16).empty());
}

void test_ccm_aad_length_encodings() {
    // Expected values cross-checked against cryptography 50.0.1 AESCCM, which follows
    // the SP 800-38C A.2.2 2-byte / 0xFFFE / 0xFFFF associated-data length encodings.
    const aes256_key key = key_from("505152535455565758595a5b5c5d5e5f"
                                    "606162636465666768696a6b6c6d6e6f");
    const auto nonce = nonce_from("101112131415161718191a1b");
    const std::vector<std::uint8_t> plain = test_util::from_hex("202122232425262728292a2b2c2d2e2f");

    struct aad_case {
        std::size_t aad_len;
        const char* sealed;
    };
    const aad_case cases[] = {
        {0xFEFF, "c839cab4e2416ee4037d8c8129d7385a3ae7ccfe167d0c49e56e358859f614c1"},
        {0xFF00, "c839cab4e2416ee4037d8c8129d7385a89d526b75f1cf8d7c4b5ab2a8fc4a5f4"},
        {0x10001, "c839cab4e2416ee4037d8c8129d7385a0f4f49814c1cfd06c16579053d478eca"},
    };

    for (const aad_case& item : cases) {
        std::vector<std::uint8_t> aad(item.aad_len);
        for (std::size_t i = 0; i < aad.size(); ++i) {
            aad[i] = static_cast<std::uint8_t>((i * 13 + 7) & 0xFF);
        }
        const std::vector<std::uint8_t> expected = test_util::from_hex(item.sealed);
        CHECK_BYTES(aes256_ccm_seal(key, nonce, plain, aad, 16), expected);
        CHECK_BYTES(aes256_ccm_open(key, nonce, expected, aad, 16), plain);

        std::vector<std::uint8_t> tampered = expected;
        tampered.back() ^= 0x01;
        CHECK_THROWS_AS(aes256_ccm_open(key, nonce, tampered, aad, 16), crypto_error);
    }
}

}  // namespace

int main() {
    test_gcm_official();
    test_gcm_short_tags();
    test_ccm_generated();
    test_ccm_parameter_errors();
    test_ccm_aad_length_encodings();
    return test_util::finish("crypto_aes_aead");
}

