#include <crypto_static_lib/hqc.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

#include "test_util.h"

namespace {

using crypto_static_lib::hqc_parameter_set;

struct kat_case {
    std::vector<std::uint8_t> seed;
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> secret_key;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> shared_secret;
};

std::string strip_cr(std::string line) {
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    return line;
}

std::vector<kat_case> load_cases(const char* path) {
    std::ifstream input(path);
    CHECK(input.good());
    std::vector<kat_case> cases;
    std::string line;
    while (std::getline(input, line)) {
        line = strip_cr(line);
        if (line.rfind("count = ", 0) == 0) {
            cases.emplace_back();
            continue;
        }
        if (cases.empty()) {
            continue;
        }
        auto assign = [&](const char* tag, std::vector<std::uint8_t>& target) {
            const std::string prefix = std::string(tag) + " = ";
            if (line.rfind(prefix, 0) == 0) {
                target = test_util::from_hex(line.substr(prefix.size()));
                return true;
            }
            return false;
        };
        if (assign("seed", cases.back().seed)) continue;
        if (assign("pk", cases.back().public_key)) continue;
        if (assign("sk", cases.back().secret_key)) continue;
        if (assign("ct", cases.back().ciphertext)) continue;
        if (assign("ss", cases.back().shared_secret)) continue;
    }
    return cases;
}

void run_kat_file(hqc_parameter_set set, const char* path) {
    const auto cases = load_cases(path);
    CHECK(!cases.empty());

    const auto sizes = crypto_static_lib::hqc_sizes_for(set);
    for (const auto& kase : cases) {
        CHECK_EQ(kase.seed.size(), std::size_t{48});
        CHECK_EQ(kase.secret_key.size(), sizes.secret_key_bytes);
        CHECK_EQ(kase.public_key.size(), sizes.public_key_bytes);
        CHECK_EQ(kase.ciphertext.size(), sizes.ciphertext_bytes);
        CHECK_EQ(kase.shared_secret.size(), sizes.shared_secret_bytes);

        // Key generation must reproduce the official public key from the
        // master seed stored in the KAT secret key.
        const auto pair = crypto_static_lib::hqc_keygen(
            set, std::span<const std::uint8_t>(kase.secret_key));
        CHECK_BYTES(pair.public_key, kase.public_key);
        CHECK_BYTES(pair.secret_key, kase.secret_key);

        // Decapsulation of the official ciphertext must recover the secret.
        const auto recovered = crypto_static_lib::hqc_decapsulate(
            set, std::span<const std::uint8_t>(kase.secret_key),
            std::span<const std::uint8_t>(kase.ciphertext));
        CHECK_BYTES(recovered, kase.shared_secret);

        // Deterministic encapsulation round-trip.
        std::vector<std::uint8_t> message(sizes.message_bytes, 0);
        for (std::size_t i = 0; i < message.size(); ++i) {
            message[i] = static_cast<std::uint8_t>(i * 7 + 1);
        }
        std::vector<std::uint8_t> salt(16, 0);
        for (std::size_t i = 0; i < salt.size(); ++i) {
            salt[i] = static_cast<std::uint8_t>(0xA0 + i);
        }
        const auto encapsulated = crypto_static_lib::hqc_encapsulate(
            set, std::span<const std::uint8_t>(pair.public_key),
            std::span<const std::uint8_t>(message), std::span<const std::uint8_t>(salt));
        CHECK_EQ(encapsulated.ciphertext.size(), sizes.ciphertext_bytes);
        CHECK_EQ(encapsulated.shared_secret.size(), sizes.shared_secret_bytes);

        const auto decapsulated = crypto_static_lib::hqc_decapsulate(
            set, std::span<const std::uint8_t>(pair.secret_key),
            std::span<const std::uint8_t>(encapsulated.ciphertext));
        CHECK_BYTES(decapsulated, encapsulated.shared_secret);

        // Tampered ciphertext must trigger implicit rejection (different key).
        auto tampered = encapsulated.ciphertext;
        tampered[0] ^= 0x01;
        const auto rejected = crypto_static_lib::hqc_decapsulate(
            set, std::span<const std::uint8_t>(pair.secret_key),
            std::span<const std::uint8_t>(tampered));
        CHECK_EQ(rejected.size(), sizes.shared_secret_bytes);
        CHECK(!std::equal(rejected.begin(), rejected.end(),
                          encapsulated.shared_secret.begin()));
    }
}

void run_argument_checks() {
    const auto sizes = crypto_static_lib::hqc_sizes_for(hqc_parameter_set::hqc_128);
    CHECK_EQ(sizes.public_key_bytes, std::size_t{2241});
    CHECK_EQ(sizes.ciphertext_bytes, std::size_t{4433});
    CHECK_EQ(sizes.secret_key_bytes, std::size_t{32});
    CHECK_EQ(sizes.shared_secret_bytes, std::size_t{32});

    std::vector<std::uint8_t> short_seed(31, 0);
    CHECK_THROWS_AS(crypto_static_lib::hqc_keygen(hqc_parameter_set::hqc_128, short_seed),
                    std::invalid_argument);

    std::vector<std::uint8_t> pk(10, 0);
    std::vector<std::uint8_t> message(16, 0);
    std::vector<std::uint8_t> salt(16, 0);
    CHECK_THROWS_AS(crypto_static_lib::hqc_encapsulate(
                        hqc_parameter_set::hqc_128, pk, message, salt),
                    std::invalid_argument);

    std::vector<std::uint8_t> sk(32, 0);
    std::vector<std::uint8_t> ct(10, 0);
    CHECK_THROWS_AS(crypto_static_lib::hqc_decapsulate(
                        hqc_parameter_set::hqc_128, sk, ct),
                    std::invalid_argument);
}

}  // namespace

int main() {
    run_argument_checks();
    run_kat_file(hqc_parameter_set::hqc_128, HQC128_KAT_PATH);
    run_kat_file(hqc_parameter_set::hqc_192, HQC192_KAT_PATH);
    run_kat_file(hqc_parameter_set::hqc_256, HQC256_KAT_PATH);
    return test_util::finish("crypto_hqc");
}
