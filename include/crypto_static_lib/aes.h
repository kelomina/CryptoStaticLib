#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <crypto_static_lib/error.h>

namespace crypto_static_lib {

using aes256_key = std::array<std::uint8_t, 32>;
using aes_block = std::array<std::uint8_t, 16>;

/// FIPS 197 single-block AES-256 encryption.
aes_block aes256_encrypt_block(const aes256_key& key, std::span<const std::uint8_t, 16> block);

/// FIPS 197 single-block AES-256 decryption.
aes_block aes256_decrypt_block(const aes256_key& key, std::span<const std::uint8_t, 16> block);

// ECB has no chaining: it exists for standard-vector validation only.
std::vector<std::uint8_t> aes256_ecb_encrypt(const aes256_key& key, std::span<const std::uint8_t> plaintext);
std::vector<std::uint8_t> aes256_ecb_decrypt(const aes256_key& key, std::span<const std::uint8_t> ciphertext);

// CBC applies PKCS#7 padding on encrypt and validates it on decrypt.
std::vector<std::uint8_t> aes256_cbc_encrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                             std::span<const std::uint8_t> plaintext);
std::vector<std::uint8_t> aes256_cbc_decrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                             std::span<const std::uint8_t> ciphertext);

// CTR keeps the 128-bit counter and never wraps; OFB and CFB are stream modes.
std::vector<std::uint8_t> aes256_ctr_xcrypt(const aes256_key& key, std::span<const std::uint8_t, 16> counter,
                                            std::span<const std::uint8_t> input);
std::vector<std::uint8_t> aes256_ofb_xcrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                            std::span<const std::uint8_t> input);

std::vector<std::uint8_t> aes256_cfb_encrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                             std::span<const std::uint8_t> plaintext, unsigned segment_bits);
std::vector<std::uint8_t> aes256_cfb_decrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                             std::span<const std::uint8_t> ciphertext, unsigned segment_bits);

// XTS takes two independent 256-bit keys and a 128-bit tweak (IEEE P1619).
std::vector<std::uint8_t> aes256_xts_encrypt(const aes256_key& data_key, const aes256_key& tweak_key,
                                             std::span<const std::uint8_t, 16> tweak,
                                             std::span<const std::uint8_t> plaintext);
std::vector<std::uint8_t> aes256_xts_decrypt(const aes256_key& data_key, const aes256_key& tweak_key,
                                             std::span<const std::uint8_t, 16> tweak,
                                             std::span<const std::uint8_t> ciphertext);

// GCM and CCM are AEAD modes; seal returns ciphertext || tag, open consumes it.
std::vector<std::uint8_t> aes256_gcm_seal(const aes256_key& key, std::span<const std::uint8_t, 12> nonce,
                                          std::span<const std::uint8_t> plaintext,
                                          std::span<const std::uint8_t> aad, std::size_t tag_len);
std::vector<std::uint8_t> aes256_gcm_open(const aes256_key& key, std::span<const std::uint8_t, 12> nonce,
                                          std::span<const std::uint8_t> in_and_tag,
                                          std::span<const std::uint8_t> aad, std::size_t tag_len);

std::vector<std::uint8_t> aes256_ccm_seal(const aes256_key& key, std::span<const std::uint8_t, 12> nonce,
                                          std::span<const std::uint8_t> plaintext,
                                          std::span<const std::uint8_t> aad, std::size_t tag_len);
std::vector<std::uint8_t> aes256_ccm_open(const aes256_key& key, std::span<const std::uint8_t, 12> nonce,
                                          std::span<const std::uint8_t> in_and_tag,
                                          std::span<const std::uint8_t> aad, std::size_t tag_len);

}  // namespace crypto_static_lib

