#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace crypto_static_lib {

/// HQC parameter sets (v5 family: HQC-1 / HQC-3 / HQC-5).
enum class hqc_parameter_set {
    hqc_128,
    hqc_192,
    hqc_256,
};

/// Byte lengths for one parameter set.
struct hqc_sizes {
    std::size_t seed_bytes;           ///< 32-byte KEM master seed
    std::size_t public_key_bytes;     ///< SEED_BYTES || s
    std::size_t secret_key_bytes;     ///< 32-byte master seed
    std::size_t ciphertext_bytes;     ///< u || v || salt
    std::size_t shared_secret_bytes;  ///< 32
    std::size_t message_bytes;        ///< k (16 / 24 / 32), deterministic encaps input
};

hqc_sizes hqc_sizes_for(hqc_parameter_set set) noexcept;

struct hqc_keypair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> secret_key;
};

/// Deterministic HQC-KEM key generation from the 32-byte master seed
/// (`seed_kem`). The returned secret key is a copy of the seed; the public key
/// is the HQC-PKE encapsulation key derived from it.
hqc_keypair hqc_keygen(hqc_parameter_set set, std::span<const std::uint8_t> seed);

struct hqc_encapsulation {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> shared_secret;
};

/// Deterministic encapsulation. `message` must be `k` bytes (16 / 24 / 32) and
/// `salt` exactly 16 bytes; callers supply them from a CSPRNG.
hqc_encapsulation hqc_encapsulate(hqc_parameter_set set,
                                  std::span<const std::uint8_t> public_key,
                                  std::span<const std::uint8_t> message,
                                  std::span<const std::uint8_t> salt);

/// Decapsulation with implicit rejection. Returns the 32-byte shared secret.
std::vector<std::uint8_t> hqc_decapsulate(hqc_parameter_set set,
                                          std::span<const std::uint8_t> secret_key,
                                          std::span<const std::uint8_t> ciphertext);

}  // namespace crypto_static_lib
