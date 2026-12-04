#pragma once

#include <array>
#include <cstdint>

#include <crypto_static_lib/error.h>

namespace crypto_static_lib {

using x25519_key = std::array<std::uint8_t, 32>;

/// X25519 public key for a 32-byte secret (RFC 7748).
x25519_key x25519_public_key(const x25519_key& secret);

/// X25519 scalar multiplication; throws crypto_error on an all-zero output.
x25519_key x25519(const x25519_key& secret, const x25519_key& peer_public_key);

}  // namespace crypto_static_lib
