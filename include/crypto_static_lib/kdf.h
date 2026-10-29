#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace crypto_static_lib {

/// HKDF-SHA256/384/512 (RFC 5869). `length` must be in [1, 255 * hashlen].
std::vector<std::uint8_t> hkdf_sha256(std::span<const std::uint8_t> ikm, std::span<const std::uint8_t> salt,
                                     std::span<const std::uint8_t> info, std::size_t length);
std::vector<std::uint8_t> hkdf_sha384(std::span<const std::uint8_t> ikm, std::span<const std::uint8_t> salt,
                                     std::span<const std::uint8_t> info, std::size_t length);
std::vector<std::uint8_t> hkdf_sha512(std::span<const std::uint8_t> ikm, std::span<const std::uint8_t> salt,
                                     std::span<const std::uint8_t> info, std::size_t length);

/// PBKDF2-HMAC-SHA256/384/512 (RFC 8018). Requires iterations >= 1 and length >= 1.
std::vector<std::uint8_t> pbkdf2_hmac_sha256(std::span<const std::uint8_t> password,
                                             std::span<const std::uint8_t> salt, std::uint32_t iterations,
                                             std::size_t length);
std::vector<std::uint8_t> pbkdf2_hmac_sha384(std::span<const std::uint8_t> password,
                                             std::span<const std::uint8_t> salt, std::uint32_t iterations,
                                             std::size_t length);
std::vector<std::uint8_t> pbkdf2_hmac_sha512(std::span<const std::uint8_t> password,
                                             std::span<const std::uint8_t> salt, std::uint32_t iterations,
                                             std::size_t length);

/// Argon2id version 0x13 (RFC 9106), single-threaded lane processing.
std::vector<std::uint8_t> argon2id(std::span<const std::uint8_t> password, std::span<const std::uint8_t> salt,
                                   std::uint32_t m_cost_kib, std::uint32_t t_cost, std::uint32_t lanes,
                                   std::size_t length, std::span<const std::uint8_t> secret = {},
                                   std::span<const std::uint8_t> ad = {});

/// Application-level derivation: HKDF-SHA256 with a versioned domain-separation label.
std::vector<std::uint8_t> derive_key(std::string_view context, std::span<const std::uint8_t> ikm,
                                     std::size_t length);

}  // namespace crypto_static_lib
