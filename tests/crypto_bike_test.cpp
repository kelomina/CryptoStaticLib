#include <crypto_static_lib/aes.h>
#include <crypto_static_lib/bike.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "test_util.h"

namespace {

using crypto_static_lib::bike_parameter_set;

// NIST AES-256 CTR DRBG (FromNIST/rng.c) used to replay the official KAT seeds.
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

std::vector<kat_case> load_cases(const std::string& path) {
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

void run_kat(bike_parameter_set set, const char* name, const std::string& dir) {
    const auto sizes = crypto_static_lib::bike_sizes_for(set);
    const auto cases = load_cases(dir + "/" + name + "-kat.rsp");
    CHECK(!cases.empty());

    for (const auto& kase : cases) {
        CHECK_EQ(kase.seed.size(), std::size_t{48});
        CHECK_EQ(kase.public_key.size(), sizes.public_key_bytes);
        CHECK_EQ(kase.secret_key.size(), sizes.secret_key_bytes);
        CHECK_EQ(kase.ciphertext.size(), sizes.ciphertext_bytes);
        CHECK_EQ(kase.shared_secret.size(), sizes.shared_secret_bytes);

        nist_drbg drbg;
        drbg.init(kase.seed);

        // Key generation consumes two 32-byte seeds (s1 for h0/h1, s2 = sigma).
        const std::vector<std::uint8_t> seeds = drbg.generate(64);
        const auto pair = crypto_static_lib::bike_keygen(
            set, std::span<const std::uint8_t>(seeds));
        CHECK_BYTES(pair.public_key, kase.public_key);
        CHECK_BYTES(pair.secret_key, kase.secret_key);

        // Encapsulation consumes a 64-byte double seed; only s1 is used.
        const std::vector<std::uint8_t> enc_seeds = drbg.generate(64);
        const auto encapsulated = crypto_static_lib::bike_encapsulate(
            set, std::span<const std::uint8_t>(pair.public_key),
            std::span<const std::uint8_t>(enc_seeds.data(), 32));
        CHECK_BYTES(encapsulated.ciphertext, kase.ciphertext);
        CHECK_BYTES(encapsulated.shared_secret, kase.shared_secret);

        // Decapsulation of the official ciphertext recovers the shared secret.
        const auto recovered = crypto_static_lib::bike_decapsulate(
            set, std::span<const std::uint8_t>(kase.secret_key),
            std::span<const std::uint8_t>(kase.ciphertext));
        CHECK_BYTES(recovered, kase.shared_secret);

        // Tampered ciphertext must fall back to implicit rejection.
        auto tampered = kase.ciphertext;
        tampered[0] ^= 0x01;
        const auto rejected = crypto_static_lib::bike_decapsulate(
            set, std::span<const std::uint8_t>(kase.secret_key),
            std::span<const std::uint8_t>(tampered));
        CHECK_EQ(rejected.size(), sizes.shared_secret_bytes);
        CHECK(!std::equal(rejected.begin(), rejected.end(), kase.shared_secret.begin()));
    }
}

void run_argument_checks() {
    struct expected {
        bike_parameter_set set;
        std::size_t pk;
        std::size_t sk;
        std::size_t ct;
    };
    const expected table[] = {
        {bike_parameter_set::bike1, 1541, 3146, 1573},
        {bike_parameter_set::bike3, 3083, 6230, 3115},
        {bike_parameter_set::bike5, 5122, 10308, 5154},
    };
    for (const auto& row : table) {
        const auto sizes = crypto_static_lib::bike_sizes_for(row.set);
        CHECK_EQ(sizes.public_key_bytes, row.pk);
        CHECK_EQ(sizes.secret_key_bytes, row.sk);
        CHECK_EQ(sizes.ciphertext_bytes, row.ct);
        CHECK_EQ(sizes.shared_secret_bytes, std::size_t{32});
    }

    std::vector<std::uint8_t> short_seeds(63, 0);
    CHECK_THROWS_AS(crypto_static_lib::bike_keygen(bike_parameter_set::bike1, short_seeds),
                    std::invalid_argument);

    std::vector<std::uint8_t> pk(10, 0);
    std::vector<std::uint8_t> coins(32, 0);
    CHECK_THROWS_AS(
        crypto_static_lib::bike_encapsulate(bike_parameter_set::bike1, pk, coins),
        std::invalid_argument);

    std::vector<std::uint8_t> sk(32, 0);
    std::vector<std::uint8_t> ct(10, 0);
    CHECK_THROWS_AS(crypto_static_lib::bike_decapsulate(bike_parameter_set::bike1, sk, ct),
                    std::invalid_argument);
}

}  // namespace

int main() {
    run_argument_checks();
    const std::string dir = BIKE_KAT_DIR;
    run_kat(bike_parameter_set::bike1, "bike-1", dir);
    run_kat(bike_parameter_set::bike3, "bike-3", dir);
    run_kat(bike_parameter_set::bike5, "bike-5", dir);
    return test_util::finish("crypto_bike");
}
