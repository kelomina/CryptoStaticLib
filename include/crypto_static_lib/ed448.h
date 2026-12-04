#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace crypto_static_lib {

using ed448_seed = std::array<std::uint8_t, 57>;
using ed448_public_key = std::array<std::uint8_t, 57>;
using ed448_signature = std::array<std::uint8_t, 114>;

/// Ed448 public key derived from a 57-byte seed (RFC 8032).
ed448_public_key ed448_public_key_from_seed(const ed448_seed& seed);

/// Deterministic Ed448 signature; context may carry up to 255 bytes.
ed448_signature ed448_sign(const ed448_seed& seed,
                           std::span<const std::uint8_t> message,
                           std::span<const std::uint8_t> context = {});

/// Strict Ed448 verification: rejects non-canonical points and S >= L.
bool ed448_verify(const ed448_public_key& public_key,
                  std::span<const std::uint8_t> message,
                  const ed448_signature& signature,
                  std::span<const std::uint8_t> context = {});

}  // namespace crypto_static_lib
