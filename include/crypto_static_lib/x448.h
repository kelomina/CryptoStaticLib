#pragma once

#include <array>
#include <cstdint>

#include <crypto_static_lib/error.h>

namespace crypto_static_lib {

using x448_key = std::array<std::uint8_t, 56>;

/// X448 public key for a 56-byte secret (RFC 7748).
x448_key x448_public_key(const x448_key& secret);

/// X448 scalar multiplication; throws crypto_error on an all-zero output.
x448_key x448(const x448_key& secret, const x448_key& peer_public_key);

}  // namespace crypto_static_lib
