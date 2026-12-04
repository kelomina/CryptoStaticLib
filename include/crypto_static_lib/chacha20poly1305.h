#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <crypto_static_lib/error.h>

namespace crypto_static_lib {

using chacha20_key = std::array<std::uint8_t, 32>;
using xchacha20poly1305_key = std::array<std::uint8_t, 32>;

/// ChaCha20 stream cipher (RFC 8439 section 2.4). `counter` is the initial 32-bit
/// block counter; the same call encrypts and decrypts. Throws std::invalid_argument
/// when the input would run past 2^32 blocks.
std::vector<std::uint8_t> chacha20_xcrypt(const chacha20_key& key,
                                          std::span<const std::uint8_t, 12> nonce,
                                          std::uint32_t counter,
                                          std::span<const std::uint8_t> input);

/// ChaCha20-Poly1305 AEAD with a 96-bit nonce (RFC 8439 section 2.8).
/// Returns ciphertext || 16-byte tag.
std::vector<std::uint8_t> chacha20poly1305_seal(const chacha20_key& key,
                                                std::span<const std::uint8_t, 12> nonce,
                                                std::span<const std::uint8_t> plaintext,
                                                std::span<const std::uint8_t> aad);

/// Verifies the 16-byte tag in constant time; throws crypto_error on mismatch.
std::vector<std::uint8_t> chacha20poly1305_open(const chacha20_key& key,
                                                std::span<const std::uint8_t, 12> nonce,
                                                std::span<const std::uint8_t> in_and_tag,
                                                std::span<const std::uint8_t> aad);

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


