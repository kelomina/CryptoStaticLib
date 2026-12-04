#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace crypto_static_lib {

using ed25519_seed = std::array<std::uint8_t, 32>;
using ed25519_public_key = std::array<std::uint8_t, 32>;
using ed25519_signature = std::array<std::uint8_t, 64>;

/// Ed25519 public key derived from a 32-byte seed (RFC 8032).
ed25519_public_key ed25519_public_key_from_seed(const ed25519_seed& seed);

/// Deterministic Ed25519 signature (PureEdDSA).
ed25519_signature ed25519_sign(const ed25519_seed& seed,
                               std::span<const std::uint8_t> message);

/// Strict Ed25519 verification: rejects non-canonical points and S >= L.
bool ed25519_verify(const ed25519_public_key& public_key,
                    std::span<const std::uint8_t> message,
                    const ed25519_signature& signature);

}  // namespace crypto_static_lib
