#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace crypto_static_lib {

/// SLH-DSA (FIPS 205) parameter sets.
enum class slhdsa_parameter_set {
    sha2_128s,
    sha2_128f,
    sha2_192s,
    sha2_192f,
    sha2_256s,
    sha2_256f,
    shake_128s,
    shake_128f,
    shake_192s,
    shake_192f,
    shake_256s,
    shake_256f,
};

/// Byte lengths for one parameter set.
struct slhdsa_sizes {
    std::size_t seed_bytes;         ///< n
    std::size_t public_key_bytes;   ///< 2n: PK.seed || PK.root
    std::size_t private_key_bytes;  ///< 4n: SK.seed || SK.prf || PK.seed || PK.root
    std::size_t signature_bytes;    ///< R || SIG_FORS || SIG_HT
};

slhdsa_sizes slhdsa_sizes_for(slhdsa_parameter_set set) noexcept;

/// FIPS 205 Algorithm 18. Each seed is n bytes; returns the 4n-byte private key.
std::vector<std::uint8_t> slhdsa_keygen(slhdsa_parameter_set set,
                                        std::span<const std::uint8_t> sk_seed,
                                        std::span<const std::uint8_t> sk_prf,
                                        std::span<const std::uint8_t> pk_seed);

/// Pure SLH-DSA signature (FIPS 205 Algorithm 22) with an empty context.
/// An empty `opt_rand` selects the deterministic variant (opt_rand = PK.seed);
/// otherwise `opt_rand` must be n bytes (hedged variant).
std::vector<std::uint8_t> slhdsa_sign(slhdsa_parameter_set set,
                                      std::span<const std::uint8_t> private_key,
                                      std::span<const std::uint8_t> message,
                                      std::span<const std::uint8_t> opt_rand = {});

/// Pure SLH-DSA verification (FIPS 205 Algorithm 24) with an empty context.
bool slhdsa_verify(slhdsa_parameter_set set,
                   std::span<const std::uint8_t> public_key,
                   std::span<const std::uint8_t> message,
                   std::span<const std::uint8_t> signature);

}  // namespace crypto_static_lib
