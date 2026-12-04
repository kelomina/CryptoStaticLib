#include <crypto_static_lib/slhdsa.h>

#include <array>
#include <cstdint>
#include <fstream>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "test_util.h"

#ifndef SLHDSA_KAT_PATH
#error "SLHDSA_KAT_PATH must be defined by the build system"
#endif

namespace {

using crypto_static_lib::slhdsa_parameter_set;

struct section {
    std::string kind;
    std::string parameter;
    std::map<std::string, std::string> fields;
};

std::optional<slhdsa_parameter_set> parse_parameter(const std::string& name) {
    struct entry {
        const char* name;
        slhdsa_parameter_set set;
    };
    static constexpr entry kTable[] = {
        {"SLH-DSA-SHA2-128s", slhdsa_parameter_set::sha2_128s},
        {"SLH-DSA-SHA2-128f", slhdsa_parameter_set::sha2_128f},
        {"SLH-DSA-SHA2-192s", slhdsa_parameter_set::sha2_192s},
        {"SLH-DSA-SHA2-192f", slhdsa_parameter_set::sha2_192f},
        {"SLH-DSA-SHA2-256s", slhdsa_parameter_set::sha2_256s},
        {"SLH-DSA-SHA2-256f", slhdsa_parameter_set::sha2_256f},
        {"SLH-DSA-SHAKE-128s", slhdsa_parameter_set::shake_128s},
        {"SLH-DSA-SHAKE-128f", slhdsa_parameter_set::shake_128f},
        {"SLH-DSA-SHAKE-192s", slhdsa_parameter_set::shake_192s},
        {"SLH-DSA-SHAKE-192f", slhdsa_parameter_set::shake_192f},
        {"SLH-DSA-SHAKE-256s", slhdsa_parameter_set::shake_256s},
        {"SLH-DSA-SHAKE-256f", slhdsa_parameter_set::shake_256f},
    };
    for (const entry& candidate : kTable) {
        if (name == candidate.name) {
            return candidate.set;
        }
    }
    return std::nullopt;
}

std::vector<section> load_sections(const char* path) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error(std::string("cannot open SLH-DSA vector file: ") + path);
    }
    std::vector<section> sections;
    section current;
    bool open = false;
    const auto flush = [&]() {
        if (open) {
            sections.push_back(current);
            current = section{};
            open = false;
        }
    };
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            flush();
            continue;
        }
        if (line.front() == '#') {
            continue;
        }
        if (line.front() == '[') {
            flush();
            const std::size_t close = line.find(']');
            if (close == std::string::npos) {
                throw std::runtime_error("malformed section header: " + line);
            }
            const std::string inner = line.substr(1, close - 1);
            const std::size_t space = inner.find(' ');
            current.kind = inner.substr(0, space);
            if (space != std::string::npos) {
                current.parameter = inner.substr(space + 1);
            }
            open = true;
            continue;
        }
        const std::size_t equals = line.find('=');
        if (!open || equals == std::string::npos) {
            throw std::runtime_error("malformed vector line: " + line);
        }
        current.fields[line.substr(0, equals)] = line.substr(equals + 1);
    }
    flush();
    return sections;
}

const std::string& field(const section& item, const char* name) {
    return item.fields.at(name);
}

}  // namespace

int main() {
    using namespace crypto_static_lib;

    const std::vector<section> sections = load_sections(SLHDSA_KAT_PATH);
    int keygen_count = 0;
    int sign_count = 0;
    int verify_count = 0;

    for (const section& item : sections) {
        const std::optional<slhdsa_parameter_set> parsed = parse_parameter(item.parameter);
        if (!parsed.has_value()) {
            CHECK(false);
            std::cerr << "unknown parameter set: " << item.parameter << '\n';
            continue;
        }
        const slhdsa_parameter_set set = *parsed;
        const slhdsa_sizes sizes = slhdsa_sizes_for(set);

        if (item.kind == "keygen") {
            const std::vector<std::uint8_t> sk = test_util::from_hex(field(item, "sk"));
            const std::vector<std::uint8_t> pk = test_util::from_hex(field(item, "pk"));
            CHECK_EQ(sk.size(), sizes.private_key_bytes);
            CHECK_EQ(pk.size(), sizes.public_key_bytes);
            const std::span<const std::uint8_t> seeds(sk.data(), sk.size());
            const std::vector<std::uint8_t> regenerated =
                slhdsa_keygen(set, seeds.subspan(0, sizes.seed_bytes),
                              seeds.subspan(sizes.seed_bytes, sizes.seed_bytes),
                              seeds.subspan(2 * sizes.seed_bytes, sizes.seed_bytes));
            CHECK_BYTES(regenerated, sk);
            CHECK_BYTES(std::span<const std::uint8_t>(regenerated.data() + 2 * sizes.seed_bytes,
                                                      sizes.public_key_bytes),
                        pk);
            ++keygen_count;
        } else if (item.kind == "siggen") {
            const std::vector<std::uint8_t> sk = test_util::from_hex(field(item, "sk"));
            const std::vector<std::uint8_t> message = test_util::from_hex(field(item, "msg"));
            const std::vector<std::uint8_t> expected = test_util::from_hex(field(item, "sig"));
            CHECK_EQ(sk.size(), sizes.private_key_bytes);
            CHECK_EQ(expected.size(), sizes.signature_bytes);
            const std::vector<std::uint8_t> actual = slhdsa_sign(set, sk, message);
            CHECK_BYTES(actual, expected);
            const auto public_key =
                std::span<const std::uint8_t>(sk.data() + 2 * sizes.seed_bytes,
                                              sizes.public_key_bytes);
            CHECK(slhdsa_verify(set, public_key, message, expected));
            std::vector<std::uint8_t> tampered = actual;
            tampered[tampered.size() - 1] ^= 0x01;
            CHECK(!slhdsa_verify(set, public_key, message, tampered));
            ++sign_count;
        } else if (item.kind == "sigver") {
            const std::vector<std::uint8_t> pk = test_util::from_hex(field(item, "pk"));
            const std::vector<std::uint8_t> message = test_util::from_hex(field(item, "msg"));
            const std::vector<std::uint8_t> signature = test_util::from_hex(field(item, "sig"));
            CHECK_EQ(pk.size(), sizes.public_key_bytes);
            CHECK_EQ(signature.size(), sizes.signature_bytes);
            const bool expected = field(item, "expect") == "pass";
            CHECK_EQ(slhdsa_verify(set, pk, message, signature), expected);
            ++verify_count;
        } else {
            CHECK(false);
        }
    }

    CHECK_EQ(keygen_count, 24);
    CHECK_EQ(sign_count, 12);
    CHECK_EQ(verify_count, 13);

    CHECK_THROWS_AS(slhdsa_keygen(slhdsa_parameter_set::shake_128s, std::vector<std::uint8_t>(15),
                                  std::vector<std::uint8_t>(16), std::vector<std::uint8_t>(16)),
                    std::invalid_argument);
    CHECK_THROWS_AS(slhdsa_sign(slhdsa_parameter_set::shake_128s, std::vector<std::uint8_t>(63),
                                std::vector<std::uint8_t>{1}),
                    std::invalid_argument);
    CHECK(!slhdsa_verify(slhdsa_parameter_set::sha2_256f, std::vector<std::uint8_t>(64),
                         std::vector<std::uint8_t>{1}, std::vector<std::uint8_t>(32)));

    // Hedged variant round trip (not covered by the deterministic KAT).
    const slhdsa_parameter_set hedged_set = slhdsa_parameter_set::sha2_128f;
    const slhdsa_sizes hedged_sizes = slhdsa_sizes_for(hedged_set);
    const std::array<std::uint8_t, 16> sk_seed_seed{1};
    const std::array<std::uint8_t, 16> sk_prf_seed{2};
    const std::array<std::uint8_t, 16> pk_seed_seed{3};
    const std::array<std::uint8_t, 16> extra_randomness{4};
    const std::vector<std::uint8_t> hedged_sk =
        slhdsa_keygen(hedged_set, sk_seed_seed, sk_prf_seed, pk_seed_seed);
    const std::span<const std::uint8_t> hedged_pk(hedged_sk.data() + 2 * hedged_sizes.seed_bytes,
                                                  hedged_sizes.public_key_bytes);
    const std::vector<std::uint8_t> hedged_message = {7, 8, 9};
    const std::vector<std::uint8_t> hedged_sig =
        slhdsa_sign(hedged_set, hedged_sk, hedged_message, extra_randomness);
    CHECK(slhdsa_verify(hedged_set, hedged_pk, hedged_message, hedged_sig));
    CHECK(!slhdsa_verify(hedged_set, hedged_pk, std::vector<std::uint8_t>{7, 8}, hedged_sig));
    const std::array<std::uint8_t, 15> short_randomness{};
    CHECK_THROWS_AS(slhdsa_sign(hedged_set, hedged_sk, hedged_message, short_randomness),
                    std::invalid_argument);

    return test_util::finish("crypto_slhdsa");
}
