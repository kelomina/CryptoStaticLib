#include "test_util.h"

#include <crypto_static_lib/kdf.h>

#include <span>
#include <string>
#include <vector>

#include "vectors/argon2id-alt.inc"

namespace {

using namespace crypto_static_lib;

std::vector<std::uint8_t> bytes(std::string_view hex) { return test_util::from_hex(hex); }
std::size_t usize(std::string_view s) { return static_cast<std::size_t>(std::stoul(std::string(s))); }

void test_rfc9106_vector() {
    const std::vector<std::uint8_t> password(32, 0x01);
    const std::vector<std::uint8_t> salt(16, 0x02);
    const std::vector<std::uint8_t> secret(8, 0x03);
    const std::vector<std::uint8_t> ad(12, 0x04);
    CHECK_BYTES(argon2id(password, salt, 32, 3, 4, 32, secret, ad),
                bytes("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
}

void test_generated_vectors() {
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

void test_repeatability() {
    const std::vector<std::uint8_t> password(16, 0xAB);
    const std::vector<std::uint8_t> salt(16, 0xCD);
    const std::vector<std::uint8_t> first = argon2id(password, salt, 64, 2, 2, 32);
    const std::vector<std::uint8_t> second = argon2id(password, salt, 64, 2, 2, 32);
    CHECK_BYTES(first, second);
}

void test_parameter_errors() {
    const std::vector<std::uint8_t> password(8, 0x01);
    const std::vector<std::uint8_t> salt(8, 0x02);
    CHECK_THROWS_AS(argon2id(password, std::vector<std::uint8_t>(7, 0), 32, 1, 1, 32), std::invalid_argument);
    CHECK_THROWS_AS(argon2id(password, salt, 8 * 2 - 1, 1, 2, 32), std::invalid_argument);
    CHECK_THROWS_AS(argon2id(password, salt, 32, 0, 1, 32), std::invalid_argument);
    CHECK_THROWS_AS(argon2id(password, salt, 32, 1, 0, 32), std::invalid_argument);
    CHECK_THROWS_AS(argon2id(password, salt, 32, 1, 1, 3), std::invalid_argument);
    CHECK_EQ(argon2id(password, salt, 8, 1, 1, 4).size(), std::size_t{4});
}

}  // namespace

int main() {
    test_rfc9106_vector();
    test_generated_vectors();
    test_repeatability();
    test_parameter_errors();
    return test_util::finish("crypto_argon2id");
}
