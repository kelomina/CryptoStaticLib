#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace crypto_static_lib {

/// BIKE (QC-MDPC KEM) parameter sets, NIST submission v5.2 (2024-10-10).
enum class bike_parameter_set {
    bike1,  ///< NIST level 1: r = 12323, dv = 71, t1 = 134
    bike3,  ///< NIST level 3: r = 24659, dv = 103, t1 = 199
    bike5,  ///< NIST level 5: r = 40973, dv = 137, t1 = 264
};

struct bike_sizes {
    std::size_t public_key_bytes;     ///< r/8 (rounded up)
    std::size_t secret_key_bytes;     ///< 2 * public_key_bytes + 64
    std::size_t ciphertext_bytes;     ///< public_key_bytes + 32
    std::size_t shared_secret_bytes;  ///< 32
    std::size_t seed_bytes;           ///< 64 (keygen: s1 || s2)
    std::size_t coins_bytes;          ///< 32 (encapsulation message seed m)
};

bike_sizes bike_sizes_for(bike_parameter_set set) noexcept;

struct bike_keypair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> secret_key;
};

/// Deterministic key generation. `seeds` is 64 bytes: the 32-byte seed s1 that
/// drives sparse h0/h1 sampling followed by the 32-byte sigma (s2).
bike_keypair bike_keygen(bike_parameter_set set, std::span<const std::uint8_t> seeds);

struct bike_encapsulation {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> shared_secret;
};

/// Deterministic encapsulation. `coins` is the 32-byte message seed m; callers
/// supply it from a CSPRNG.
bike_encapsulation bike_encapsulate(bike_parameter_set set,
                                    std::span<const std::uint8_t> public_key,
                                    std::span<const std::uint8_t> coins);

/// Decapsulation with implicit rejection (sigma-derived key on failure).
std::vector<std::uint8_t> bike_decapsulate(bike_parameter_set set,
                                           std::span<const std::uint8_t> secret_key,
                                           std::span<const std::uint8_t> ciphertext);

}  // namespace crypto_static_lib
