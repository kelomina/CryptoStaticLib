#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "secure_clear.h"

namespace crypto_static_lib::detail {

constexpr std::size_t aes256_round_key_bytes = 240;
constexpr std::size_t aes256_rounds = 14;

/// Expanded AES-256 key schedule; wiped on destruction.
struct aes256_round_keys {
    std::array<std::uint8_t, aes256_round_key_bytes> bytes{};

    aes256_round_keys() = default;
    aes256_round_keys(const aes256_round_keys&) = default;
    aes256_round_keys& operator=(const aes256_round_keys&) = default;
    aes256_round_keys(aes256_round_keys&&) = default;
    aes256_round_keys& operator=(aes256_round_keys&&) = default;

    ~aes256_round_keys() noexcept { secure_clear(bytes.data(), bytes.size()); }
};

void expand_key(const std::array<std::uint8_t, 32>& key, aes256_round_keys& out) noexcept;

void encrypt_block_raw(const aes256_round_keys& keys, const std::uint8_t in[16], std::uint8_t out[16]) noexcept;
void decrypt_block_raw(const aes256_round_keys& keys, const std::uint8_t in[16], std::uint8_t out[16]) noexcept;

}  // namespace crypto_static_lib::detail
