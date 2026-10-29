#include "test_util.h"

#include <crypto_static_lib/kdf.h>

#include <span>
#include <string>
#include <vector>

#include "vectors/hkdf.inc"
#include "vectors/pbkdf2.inc"
#include "vectors/derivekey.inc"
#include "vectors/argon2id-alt.inc"

namespace {

using namespace crypto_static_lib;

std::vector<std::uint8_t> bytes(std::string_view hex) { return test_util::from_hex(hex); }
std::vector<std::uint8_t> text(std::string_view s) { return {s.begin(), s.end()}; }
std::size_t usize(std::string_view s) { return static_cast<std::size_t>(std::stoul(std::string(s))); }

// RFC 5869 Appendix A.1 - A.3 (HKDF-SHA256).
void test_rfc5869() {
    // A.1
    {
        const auto ikm = bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        const auto salt = bytes("000102030405060708090a0b0c");
        const auto info = bytes("f0f1f2f3f4f5f6f7f8f9");
        const std::vector<std::uint8_t> okm = hkdf_sha256(ikm, salt, info, 42);
        CHECK_BYTES(okm, bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                               "34007208d5b887185865"));
    }
    // A.2 (long inputs)
    {
        std::vector<std::uint8_t> ikm(80);
        std::vector<std::uint8_t> salt(80);
        std::vector<std::uint8_t> info(80);
        for (std::size_t i = 0; i < 80; ++i) {
            ikm[i] = static_cast<std::uint8_t>(i);
            salt[i] = static_cast<std::uint8_t>(0x60 + i);
            info[i] = static_cast<std::uint8_t>(0xB0 + i);
        }
        const std::vector<std::uint8_t> okm = hkdf_sha256(ikm, salt, info, 82);
        CHECK_BYTES(okm, bytes("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                               "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                               "cc30c58179ec3e87c14c01d5c1f3434f1d87"));
    }
    // A.3 (empty salt and info)
    {
        const auto ikm = bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        const std::vector<std::uint8_t> okm = hkdf_sha256(ikm, {}, {}, 42);
        CHECK_BYTES(okm, bytes("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                               "9d201395faa4b61a96c8"));
    }
}

void test_hkdf_boundaries() {
    const auto ikm = bytes("0102030405");
    CHECK_THROWS_AS(hkdf_sha256(ikm, {}, {}, 0), std::invalid_argument);
    CHECK_THROWS_AS(hkdf_sha256(ikm, {}, {}, 255 * 32 + 1), std::invalid_argument);
    CHECK_EQ(hkdf_sha256(ikm, {}, {}, 255 * 32).size(), std::size_t{255 * 32});
    CHECK_THROWS_AS(hkdf_sha384(ikm, {}, {}, 255 * 48 + 1), std::invalid_argument);
    CHECK_THROWS_AS(hkdf_sha512(ikm, {}, {}, 0), std::invalid_argument);
}

void test_hkdf_generated() {
    for (std::size_t i = 0; i < test_vectors::hkdf_count; ++i) {
        const auto& item = test_vectors::hkdf_cases[i];
        const auto ikm = bytes(item.ikm);
        const auto salt = bytes(item.salt);
        const auto info = bytes(item.info);
        const std::size_t length = usize(item.length);
        const std::string hash = item.hash;
        std::vector<std::uint8_t> okm;
        if (hash == "sha384") {
            okm = hkdf_sha384(ikm, salt, info, length);
        } else {
            okm = hkdf_sha512(ikm, salt, info, length);
        }
        CHECK_BYTES(okm, bytes(item.okm));
    }
}

// RFC 6070-adjacent PBKDF2-HMAC-SHA256 known vectors (RFC 7914 section 11 references) plus generated rows.
void test_pbkdf2() {
    // Widely published PBKDF2-HMAC-SHA256 vector.
    CHECK_BYTES(pbkdf2_hmac_sha256(text("password"), text("salt"), 1, 32),
                bytes("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"));
    CHECK_BYTES(pbkdf2_hmac_sha256(text("password"), text("salt"), 4096, 32),
                bytes("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"));

    for (std::size_t i = 0; i < test_vectors::pbkdf2_count; ++i) {
        const auto& item = test_vectors::pbkdf2_cases[i];
        const auto password = bytes(item.password);
        const auto salt = bytes(item.salt);
        const std::uint32_t iterations = static_cast<std::uint32_t>(usize(item.iterations));
        const std::size_t length = usize(item.length);
        const std::string hash = item.hash;
        std::vector<std::uint8_t> okm;
        if (hash == "sha256") {
            okm = pbkdf2_hmac_sha256(password, salt, iterations, length);
        } else if (hash == "sha384") {
            okm = pbkdf2_hmac_sha384(password, salt, iterations, length);
        } else {
            okm = pbkdf2_hmac_sha512(password, salt, iterations, length);
        }
        CHECK_BYTES(okm, bytes(item.okm));
    }

    CHECK_THROWS_AS(pbkdf2_hmac_sha256(text("p"), text("s"), 0, 32), std::invalid_argument);
    CHECK_THROWS_AS(pbkdf2_hmac_sha256(text("p"), text("s"), 1, 0), std::invalid_argument);
}

void test_derive_key() {
    for (std::size_t i = 0; i < test_vectors::derivekey_count; ++i) {
        const auto& item = test_vectors::derivekey_cases[i];
        const auto raw_context = test_util::from_hex(item.context);
        const std::string_view context_view(reinterpret_cast<const char*>(raw_context.data()), raw_context.size());
        const auto ikm = bytes(item.ikm);
        const std::size_t length = usize(item.length);
        CHECK_BYTES(derive_key(context_view, ikm, length), bytes(item.okm));
    }
    const auto ikm = bytes("0102030405");
    CHECK_THROWS_AS(derive_key(std::string(256, 'a'), ikm, 32), std::invalid_argument);
    CHECK_THROWS_AS(derive_key("ctx", ikm, 0), std::invalid_argument);
    CHECK_THROWS_AS(derive_key("ctx", ikm, 8161), std::invalid_argument);
    CHECK_EQ(derive_key("ctx", ikm, 8160).size(), std::size_t{8160});
}

void test_argon2id_rfc9106() {
    const std::vector<std::uint8_t> password(32, 0x01);
    const std::vector<std::uint8_t> salt(16, 0x02);
    const std::vector<std::uint8_t> secret(8, 0x03);
    const std::vector<std::uint8_t> ad(12, 0x04);
    CHECK_BYTES(argon2id(password, salt, 32, 3, 4, 32, secret, ad),
                bytes("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));

    // Repeatability.
    CHECK_BYTES(argon2id(password, salt, 32, 3, 4, 32, secret, ad),
                argon2id(password, salt, 32, 3, 4, 32, secret, ad));
}

void test_argon2id_generated() {
    for (std::size_t i = 0; i < test_vectors::argon2id_alt_count; ++i) {
        const auto& item = test_vectors::argon2id_alt_cases[i];
        const auto password = bytes(item.password);
        const auto salt = bytes(item.salt);
        const std::uint32_t m_cost = static_cast<std::uint32_t>(usize(item.m_cost));
        const std::uint32_t t_cost = static_cast<std::uint32_t>(usize(item.t_cost));
        const std::uint32_t lanes = static_cast<std::uint32_t>(usize(item.lanes));
        const std::size_t length = usize(item.length);
        CHECK_BYTES(argon2id(password, salt, m_cost, t_cost, lanes, length), bytes(item.tag));
    }
}

void test_argon2id_parameters() {
    const std::vector<std::uint8_t> password(8, 0x01);
    const std::vector<std::uint8_t> salt(8, 0x02);
    CHECK_THROWS_AS(argon2id(password, std::vector<std::uint8_t>(7, 0), 32, 1, 1, 32), std::invalid_argument);
    CHECK_THROWS_AS(argon2id(password, salt, 4, 1, 1, 32), std::invalid_argument);
    CHECK_THROWS_AS(argon2id(password, salt, 32, 0, 1, 32), std::invalid_argument);
    CHECK_THROWS_AS(argon2id(password, salt, 32, 1, 0, 32), std::invalid_argument);
    CHECK_THROWS_AS(argon2id(password, salt, 32, 1, 1, 3), std::invalid_argument);
}

}  // namespace

int main() {
    test_rfc5869();
    test_hkdf_boundaries();
    test_hkdf_generated();
    test_pbkdf2();
    test_derive_key();
    test_argon2id_rfc9106();
    test_argon2id_generated();
    test_argon2id_parameters();
    return test_util::finish("crypto_kdf");
}

