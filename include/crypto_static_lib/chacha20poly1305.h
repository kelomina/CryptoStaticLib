#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <crypto_static_lib/error.h>

namespace crypto_static_lib {

using xchacha20poly1305_key = std::array<std::uint8_t, 32>;

/// XChaCha20-Poly1305 AEAD (draft-irtf-cfrg-xchacha-03). Returns ciphertext || tag.
std::vector<std::uint8_t> xchacha20poly1305_seal(const std::array<std::uint8_t, 32>& key,
                                                 std::span<const std::uint8_t, 24> nonce,
                                                 std::span<const std::uint8_t> plaintext,
                                                 std::span<const std::uint8_t> aad);

/// Verifies the 16-byte tag in constant time; throws crypto_error on mismatch.
std::vector<std::uint8_t> xchacha20poly1305_open(const std::array<std::uint8_t, 32>& key,
                                                 std::span<const std::uint8_t, 24> nonce,
                                                 std::span<const std::uint8_t> in_and_tag,
                                                 std::span<const std::uint8_t> aad);

}  // namespace crypto_static_lib


