#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include <crypto_static_lib/sha2.h>

namespace crypto_static_lib {

using hmac_sha256_tag = std::array<std::uint8_t, 32>;
using hmac_sha384_tag = std::array<std::uint8_t, 48>;
using hmac_sha512_tag = std::array<std::uint8_t, 64>;

hmac_sha256_tag hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);
hmac_sha384_tag hmac_sha384(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);
hmac_sha512_tag hmac_sha512(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);

/// Incremental HMAC-SHA256 (RFC 2104). One `finish` per context.
class hmac_sha256_ctx {
public:
    explicit hmac_sha256_ctx(std::span<const std::uint8_t> key);
    /// Wipes the buffered outer key (hash states wipe themselves).
    ~hmac_sha256_ctx() noexcept;
    hmac_sha256_ctx(const hmac_sha256_ctx&) = default;
    hmac_sha256_ctx& operator=(const hmac_sha256_ctx&) = default;
    void update(std::span<const std::uint8_t> data);
    hmac_sha256_tag finish();

private:
    sha256 inner_;
    sha256 outer_;
    std::array<std::uint8_t, 64> outer_key_{};
    bool finished_ = false;
};

class hmac_sha384_ctx {
public:
    explicit hmac_sha384_ctx(std::span<const std::uint8_t> key);
    ~hmac_sha384_ctx() noexcept;
    hmac_sha384_ctx(const hmac_sha384_ctx&) = default;
    hmac_sha384_ctx& operator=(const hmac_sha384_ctx&) = default;
    void update(std::span<const std::uint8_t> data);
    hmac_sha384_tag finish();

private:
    sha384 inner_;
    sha384 outer_;
    std::array<std::uint8_t, 128> outer_key_{};
    bool finished_ = false;
};

class hmac_sha512_ctx {
public:
    explicit hmac_sha512_ctx(std::span<const std::uint8_t> key);
    ~hmac_sha512_ctx() noexcept;
    hmac_sha512_ctx(const hmac_sha512_ctx&) = default;
    hmac_sha512_ctx& operator=(const hmac_sha512_ctx&) = default;
    void update(std::span<const std::uint8_t> data);
    hmac_sha512_tag finish();

private:
    sha512 inner_;
    sha512 outer_;
    std::array<std::uint8_t, 128> outer_key_{};
    bool finished_ = false;
};

}  // namespace crypto_static_lib


