#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace crypto_static_lib {

/// Classic McEliece parameter sets (NIST round-4 submission, 2022-10-23).
enum class cmce_parameter_set {
    mceliece348864,
    mceliece348864f,
    mceliece460896,
    mceliece460896f,
    mceliece6688128,
    mceliece6688128f,
    mceliece6960119,
    mceliece6960119f,
    mceliece8192128,
    mceliece8192128f,
};

/// Byte lengths for one parameter set.
struct cmce_sizes {
    std::size_t public_key_bytes;     ///< 261120 for mceliece348864
    std::size_t secret_key_bytes;     ///< 6492
    std::size_t ciphertext_bytes;     ///< 96 (syndrome)
    std::size_t shared_secret_bytes;  ///< 32
    std::size_t delta_bytes;          ///< 32-byte key-generation seed
    std::size_t coins_bytes;          ///< 32-byte encapsulation seed
};

cmce_sizes cmce_sizes_for(cmce_parameter_set set) noexcept;

struct cmce_keypair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> secret_key;
};

/// Deterministic Classic McEliece key generation. `delta` is the 32-byte seed
/// that the reference implementation draws internally; replaying the same
/// `delta` reproduces the same key pair bit-for-bit.
cmce_keypair cmce_keygen(cmce_parameter_set set, std::span<const std::uint8_t> delta);

struct cmce_encapsulation {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> shared_secret;
};

/// Deterministic encapsulation. `coins` is a 32-byte seed that is expanded with
/// SHAKE256 into the error-vector rejection sampler; callers supply it from a
/// CSPRNG.
cmce_encapsulation cmce_encapsulate(cmce_parameter_set set,
                                    std::span<const std::uint8_t> public_key,
                                    std::span<const std::uint8_t> coins);

/// Decapsulation with implicit rejection. Returns the 32-byte shared secret.
std::vector<std::uint8_t> cmce_decapsulate(cmce_parameter_set set,
                                           std::span<const std::uint8_t> secret_key,
                                           std::span<const std::uint8_t> ciphertext);

}  // namespace crypto_static_lib
