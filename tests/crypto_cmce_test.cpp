#include <crypto_static_lib/cmce.h>
#include <crypto_static_lib/sha2.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#include "test_util.h"

namespace {

using crypto_static_lib::cmce_parameter_set;

struct kat_case {
    std::vector<std::uint8_t> secret_key;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> shared_secret;
};

struct kat_digest {
    std::string set;
    std::size_t pk_bytes = 0;
    std::string pk_sha256;
    std::string sk_sha256;
};

struct set_entry {
    cmce_parameter_set set;
    const char* name;
};

const set_entry kSets[] = {
    {cmce_parameter_set::mceliece348864, "mceliece348864"},
    {cmce_parameter_set::mceliece348864f, "mceliece348864f"},
    {cmce_parameter_set::mceliece460896, "mceliece460896"},
    {cmce_parameter_set::mceliece460896f, "mceliece460896f"},
    {cmce_parameter_set::mceliece6688128, "mceliece6688128"},
    {cmce_parameter_set::mceliece6688128f, "mceliece6688128f"},
    {cmce_parameter_set::mceliece6960119, "mceliece6960119"},
    {cmce_parameter_set::mceliece6960119f, "mceliece6960119f"},
    {cmce_parameter_set::mceliece8192128, "mceliece8192128"},
    {cmce_parameter_set::mceliece8192128f, "mceliece8192128f"},
};

std::string strip_cr(std::string line) {
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    return line;
}

kat_case load_case(const std::string& path) {
    std::ifstream input(path);
    CHECK(input.good());
    kat_case kase;
    std::string line;
    while (std::getline(input, line)) {
        line = strip_cr(line);
        auto assign = [&](const char* tag, std::vector<std::uint8_t>& target) {
            const std::string prefix = std::string(tag) + " = ";
            if (line.rfind(prefix, 0) == 0) {
                target = test_util::from_hex(line.substr(prefix.size()));
                return true;
            }
            return false;
        };
        if (assign("sk", kase.secret_key)) continue;
        if (assign("ct", kase.ciphertext)) continue;
        if (assign("ss", kase.shared_secret)) continue;
    }
    return kase;
}

std::vector<kat_digest> load_digests(const std::string& path) {
    std::ifstream input(path);
    CHECK(input.good());
    std::vector<kat_digest> digests;
    std::string line;
    while (std::getline(input, line)) {
        line = strip_cr(line);
        auto value_of = [&](const char* tag) -> std::string {
            const std::string prefix = std::string(tag) + " = ";
            if (line.rfind(prefix, 0) == 0) {
                return line.substr(prefix.size());
            }
            return std::string();
        };
        const std::string set = value_of("set");
        if (!set.empty()) {
            digests.push_back(kat_digest{});
            digests.back().set = set;
            continue;
        }
        if (digests.empty()) {
            continue;
        }
        const std::string pk_bytes = value_of("pk_bytes");
        if (!pk_bytes.empty()) {
            digests.back().pk_bytes = static_cast<std::size_t>(std::stoull(pk_bytes));
            continue;
        }
        const std::string pk_sha = value_of("pk_sha256");
        if (!pk_sha.empty()) {
            digests.back().pk_sha256 = pk_sha;
            continue;
        }
        const std::string sk_sha = value_of("sk_sha256");
        if (!sk_sha.empty()) {
            digests.back().sk_sha256 = sk_sha;
        }
    }
    return digests;
}

std::string sha256_hex(std::span<const std::uint8_t> data) {
    const auto digest = crypto_static_lib::sha256::hash(data);
    return test_util::to_hex(std::span<const std::uint8_t>(digest.data(), digest.size()));
}

void run_kat(const set_entry& entry, const std::string& kat_dir,
             const std::vector<kat_digest>& digests) {
    const auto sizes = crypto_static_lib::cmce_sizes_for(entry.set);
    const std::string stem = std::string(entry.name).substr(std::string_view("mceliece").size());
    const kat_case kase = load_case(kat_dir + "/cmce-" + stem + "-kat.rsp");
    CHECK_EQ(kase.secret_key.size(), sizes.secret_key_bytes);
    CHECK_EQ(kase.ciphertext.size(), sizes.ciphertext_bytes);
    CHECK_EQ(kase.shared_secret.size(), sizes.shared_secret_bytes);

    const kat_digest* digest = nullptr;
    for (const auto& item : digests) {
        if (item.set == entry.name) {
            digest = &item;
            break;
        }
    }
    CHECK(digest != nullptr);
    if (digest != nullptr) {
        CHECK_EQ(digest->pk_bytes, sizes.public_key_bytes);
    }

    // Replaying the 32-byte delta stored at the front of the official secret
    // key must reproduce the official key pair bit-for-bit (verified by the
    // SHA-256 digests of the official pk/sk, which are too large to store).
    const std::span<const std::uint8_t> delta(kase.secret_key.data(), sizes.delta_bytes);
    const auto pair = crypto_static_lib::cmce_keygen(entry.set, delta);
    CHECK_EQ(pair.public_key.size(), sizes.public_key_bytes);
    CHECK_EQ(pair.secret_key.size(), sizes.secret_key_bytes);
    if (digest != nullptr) {
        CHECK_EQ(sha256_hex(pair.public_key), digest->pk_sha256);
        CHECK_EQ(sha256_hex(pair.secret_key), digest->sk_sha256);
        CHECK_EQ(sha256_hex(kase.secret_key), digest->sk_sha256);
    }

    // Decapsulating the official ciphertext must recover the shared secret.
    const auto recovered = crypto_static_lib::cmce_decapsulate(
        entry.set, std::span<const std::uint8_t>(kase.secret_key),
        std::span<const std::uint8_t>(kase.ciphertext));
    CHECK_BYTES(recovered, kase.shared_secret);

    // Deterministic encapsulation round-trip.
    std::vector<std::uint8_t> coins(sizes.coins_bytes, 0);
    for (std::size_t i = 0; i < coins.size(); ++i) {
        coins[i] = static_cast<std::uint8_t>(i * 13 + 5);
    }
    const auto encapsulated = crypto_static_lib::cmce_encapsulate(
        entry.set, std::span<const std::uint8_t>(pair.public_key),
        std::span<const std::uint8_t>(coins));
    CHECK_EQ(encapsulated.ciphertext.size(), sizes.ciphertext_bytes);
    CHECK_EQ(encapsulated.shared_secret.size(), sizes.shared_secret_bytes);

    const auto decapsulated = crypto_static_lib::cmce_decapsulate(
        entry.set, std::span<const std::uint8_t>(pair.secret_key),
        std::span<const std::uint8_t>(encapsulated.ciphertext));
    CHECK_BYTES(decapsulated, encapsulated.shared_secret);

    // Tampered ciphertext must trigger implicit rejection.
    auto tampered = encapsulated.ciphertext;
    tampered[0] ^= 0x01;
    const auto rejected = crypto_static_lib::cmce_decapsulate(
        entry.set, std::span<const std::uint8_t>(pair.secret_key),
        std::span<const std::uint8_t>(tampered));
    CHECK_EQ(rejected.size(), sizes.shared_secret_bytes);
    CHECK(!std::equal(rejected.begin(), rejected.end(), encapsulated.shared_secret.begin()));
}

void run_argument_checks() {
    struct expected {
        cmce_parameter_set set;
        std::size_t pk;
        std::size_t sk;
        std::size_t ct;
    };
    const expected table[] = {
        {cmce_parameter_set::mceliece348864, 261120, 6492, 96},
        {cmce_parameter_set::mceliece460896, 524160, 13608, 156},
        {cmce_parameter_set::mceliece6688128, 1044992, 13932, 208},
        {cmce_parameter_set::mceliece6960119, 1047319, 13948, 194},
        {cmce_parameter_set::mceliece8192128, 1357824, 14120, 208},
    };
    for (const auto& row : table) {
        const auto sizes = crypto_static_lib::cmce_sizes_for(row.set);
        CHECK_EQ(sizes.public_key_bytes, row.pk);
        CHECK_EQ(sizes.secret_key_bytes, row.sk);
        CHECK_EQ(sizes.ciphertext_bytes, row.ct);
        CHECK_EQ(sizes.shared_secret_bytes, std::size_t{32});
    }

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
    const std::string kat_dir = CMCE_KAT_DIR;
    const auto digests = load_digests(kat_dir + "/cmce-kat-sha256.txt");
    CHECK_EQ(digests.size(), std::size_t{10});
    for (const auto& entry : kSets) {
        run_kat(entry, kat_dir, digests);
    }
    return test_util::finish("crypto_cmce");
}
