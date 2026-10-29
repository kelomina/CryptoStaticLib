#pragma once

// Internal test hooks for ChaCha20 / Poly1305 / RFC 8439 AEAD vectors.
// Not installed; the test suite resolves it through the src include path.

#include <crypto_static_lib/chacha20poly1305.h>

namespace crypto_static_lib::detail {

void chacha20_keystream_block(const std::uint8_t key[32], std::uint32_t counter,
                              const std::uint8_t nonce[12], std::uint8_t out[64]) noexcept;
void poly1305_oneshot(const std::uint8_t key[32], std::span<const std::uint8_t> message,
                      std::uint8_t out[16]) noexcept;
std::vector<std::uint8_t> chacha20poly1305_seal(const std::uint8_t key[32],
                                                std::span<const std::uint8_t, 12> nonce,
                                                std::span<const std::uint8_t> plaintext,
                                                std::span<const std::uint8_t> aad);
std::vector<std::uint8_t> chacha20poly1305_open(const std::uint8_t key[32],
                                                std::span<const std::uint8_t, 12> nonce,
                                                std::span<const std::uint8_t> in_and_tag,
                                                std::span<const std::uint8_t> aad);

}  // namespace crypto_static_lib::detail
