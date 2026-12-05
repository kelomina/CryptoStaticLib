#include <crypto_static_lib/hqc.h>

#include <crypto_static_lib/aes.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "test_util.h"

namespace {

using crypto_static_lib::hqc_parameter_set;

// NIST AES-256 CTR DRBG (FromNIST rng.c) used to replay the official KAT seeds.
class nist_drbg {
public:
    void init(std::span<const std::uint8_t> entropy48) {
        key_.fill(0);
        v_.fill(0);
        update(entropy48);
        reseed_counter_ = 1;
    }

    std::vector<std::uint8_t> generate(std::size_t length) {
        std::vector<std::uint8_t> out(length, 0);
        std::vector<std::uint8_t> block(16, 0);
        std::size_t offset = 0;
        while (offset < length) {
            increment_v();
            encrypt(v_, block);
            const std::size_t take = std::min<std::size_t>(16, length - offset);
            std::memcpy(out.data() + offset, block.data(), take);
            offset += take;
        }
        update({});
        ++reseed_counter_;
        return out;
    }

private:
    void encrypt(const std::array<std::uint8_t, 16>& block_in,
                 std::vector<std::uint8_t>& block_out) {
        crypto_static_lib::aes256_key key{};
        std::memcpy(key.data(), key_.data(), 32);
        const auto cipher =
            crypto_static_lib::aes256_encrypt_block(key, std::span<const std::uint8_t, 16>(block_in));
        std::memcpy(block_out.data(), cipher.data(), 16);
    }

    void increment_v() {
        for (int j = 15; j >= 0; --j) {
            if (v_[static_cast<std::size_t>(j)] == 0xFF) {
                v_[static_cast<std::size_t>(j)] = 0;
            } else {
                ++v_[static_cast<std::size_t>(j)];
                break;
            }
        }
    }

    void update(std::span<const std::uint8_t> provided) {
        std::array<std::uint8_t, 48> temp{};
        std::vector<std::uint8_t> block(16, 0);
        for (int i = 0; i < 3; ++i) {
            increment_v();
            encrypt(v_, block);
            std::memcpy(temp.data() + 16 * i, block.data(), 16);
        }
        if (!provided.empty()) {
            for (std::size_t i = 0; i < 48; ++i) {
                temp[i] ^= provided[i];
            }
        }
        std::memcpy(key_.data(), temp.data(), 32);
        std::memcpy(v_.data(), temp.data() + 32, 16);
    }

    std::array<std::uint8_t, 32> key_{};
    std::array<std::uint8_t, 16> v_{};
    int reseed_counter_ = 0;
};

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

        // Replay the official KAT randomness: the 48-byte DRBG seed yields the
        // 32-byte KEM master seed, then the encapsulation message and salt.
        nist_drbg drbg;
        drbg.init(kase.seed);
        const std::vector<std::uint8_t> seed_kem = drbg.generate(sizes.secret_key_bytes);
        CHECK_BYTES(seed_kem, kase.secret_key);

        const auto pair = crypto_static_lib::hqc_keygen(
            set, std::span<const std::uint8_t>(seed_kem));
        CHECK_BYTES(pair.public_key, kase.public_key);
        CHECK_BYTES(pair.secret_key, kase.secret_key);

        const std::vector<std::uint8_t> message = drbg.generate(sizes.message_bytes);
        const std::vector<std::uint8_t> salt = drbg.generate(16);

        const auto encapsulated = crypto_static_lib::hqc_encapsulate(
            set, std::span<const std::uint8_t>(pair.public_key),
            std::span<const std::uint8_t>(message), std::span<const std::uint8_t>(salt));
        CHECK_BYTES(encapsulated.ciphertext, kase.ciphertext);
        CHECK_BYTES(encapsulated.shared_secret, kase.shared_secret);

        // Decapsulation of the official ciphertext must recover the secret.
        const auto recovered = crypto_static_lib::hqc_decapsulate(
            set, std::span<const std::uint8_t>(pair.secret_key),
            std::span<const std::uint8_t>(kase.ciphertext));
        CHECK_BYTES(recovered, kase.shared_secret);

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
