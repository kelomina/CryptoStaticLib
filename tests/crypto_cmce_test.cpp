#include <crypto_static_lib/cmce.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

#include "test_util.h"

namespace {

using crypto_static_lib::cmce_parameter_set;

struct kat_case {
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
        if (assign("pk", cases.back().public_key)) continue;
        if (assign("sk", cases.back().secret_key)) continue;
        if (assign("ct", cases.back().ciphertext)) continue;
        if (assign("ss", cases.back().shared_secret)) continue;
    }
    return cases;
}

void run_kat_file(cmce_parameter_set set, const char* path) {
    const auto cases = load_cases(path);
    CHECK(!cases.empty());

    const auto sizes = crypto_static_lib::cmce_sizes_for(set);
    for (const auto& kase : cases) {
        CHECK_EQ(kase.secret_key.size(), sizes.secret_key_bytes);
        CHECK_EQ(kase.public_key.size(), sizes.public_key_bytes);
        CHECK_EQ(kase.ciphertext.size(), sizes.ciphertext_bytes);
        CHECK_EQ(kase.shared_secret.size(), sizes.shared_secret_bytes);

        // Replaying the 32-byte delta stored at the front of the official
        // secret key must reproduce the official key pair bit-for-bit.
        const std::span<const std::uint8_t> delta(kase.secret_key.data(),
                                                  sizes.delta_bytes);
        const auto pair = crypto_static_lib::cmce_keygen(set, delta);
        CHECK_BYTES(pair.public_key, kase.public_key);
        CHECK_BYTES(pair.secret_key, kase.secret_key);

        // Decapsulating the official ciphertext must recover the shared secret.
        const auto recovered = crypto_static_lib::cmce_decapsulate(
            set, std::span<const std::uint8_t>(kase.secret_key),
            std::span<const std::uint8_t>(kase.ciphertext));
        CHECK_BYTES(recovered, kase.shared_secret);

        // Deterministic encapsulation round-trip.
        std::vector<std::uint8_t> coins(sizes.coins_bytes, 0);
        for (std::size_t i = 0; i < coins.size(); ++i) {
            coins[i] = static_cast<std::uint8_t>(i * 13 + 5);
        }
        const auto encapsulated = crypto_static_lib::cmce_encapsulate(
            set, std::span<const std::uint8_t>(pair.public_key),
            std::span<const std::uint8_t>(coins));
        CHECK_EQ(encapsulated.ciphertext.size(), sizes.ciphertext_bytes);
        CHECK_EQ(encapsulated.shared_secret.size(), sizes.shared_secret_bytes);

        const auto decapsulated = crypto_static_lib::cmce_decapsulate(
            set, std::span<const std::uint8_t>(pair.secret_key),
            std::span<const std::uint8_t>(encapsulated.ciphertext));
        CHECK_BYTES(decapsulated, encapsulated.shared_secret);

        // Tampered ciphertext must trigger implicit rejection.
        auto tampered = encapsulated.ciphertext;
        tampered[0] ^= 0x01;
        const auto rejected = crypto_static_lib::cmce_decapsulate(
            set, std::span<const std::uint8_t>(pair.secret_key),
            std::span<const std::uint8_t>(tampered));
        CHECK_EQ(rejected.size(), sizes.shared_secret_bytes);
        CHECK(!std::equal(rejected.begin(), rejected.end(),
                          encapsulated.shared_secret.begin()));
    }
}

void run_argument_checks() {
    const auto sizes = crypto_static_lib::cmce_sizes_for(cmce_parameter_set::mceliece348864);
    CHECK_EQ(sizes.public_key_bytes, std::size_t{261120});
    CHECK_EQ(sizes.secret_key_bytes, std::size_t{6492});
    CHECK_EQ(sizes.ciphertext_bytes, std::size_t{96});
    CHECK_EQ(sizes.shared_secret_bytes, std::size_t{32});

    std::vector<std::uint8_t> short_delta(31, 0);
    CHECK_THROWS_AS(crypto_static_lib::cmce_keygen(cmce_parameter_set::mceliece348864, short_delta),
                    std::invalid_argument);

    std::vector<std::uint8_t> pk(10, 0);
    std::vector<std::uint8_t> coins(32, 0);
    CHECK_THROWS_AS(crypto_static_lib::cmce_encapsulate(
                        cmce_parameter_set::mceliece348864, pk, coins),
                    std::invalid_argument);

    std::vector<std::uint8_t> sk(32, 0);
    std::vector<std::uint8_t> ct(10, 0);
    CHECK_THROWS_AS(crypto_static_lib::cmce_decapsulate(
                        cmce_parameter_set::mceliece348864, sk, ct),
                    std::invalid_argument);
}

}  // namespace

int main() {
    run_argument_checks();
    run_kat_file(cmce_parameter_set::mceliece348864, CMCE_KAT_PATH);
    run_kat_file(cmce_parameter_set::mceliece348864f, CMCEF_KAT_PATH);
    return test_util::finish("crypto_cmce");
}
