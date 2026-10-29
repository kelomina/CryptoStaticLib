#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto_static_lib::detail {

/// BLAKE2b-512 with optional keyed mode (RFC 7693).
void blake2b_512(const std::uint8_t* in, std::size_t len, const std::uint8_t* key, std::size_t keylen,
                 std::uint8_t out[64]);

/// BLAKE2b with a digest length parameter (1..64), unkeyed. Output is `outlen` bytes.
void blake2b_hash(std::size_t outlen, const std::uint8_t* in, std::size_t len, std::uint8_t* out);

/// Argon2 variable-length hash H' (RFC 9106 section 3.3).
void argon2_h_prime(const std::uint8_t* in, std::size_t len, std::uint8_t* out, std::size_t outlen);

}  // namespace crypto_static_lib::detail

