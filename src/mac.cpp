#include <crypto_static_lib/mac.h>

#include <cstring>
#include <stdexcept>
#include <vector>

#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

template <std::size_t BlockSize, typename Hash, typename Tag>
std::array<std::uint8_t, BlockSize> normalize_key(std::span<const std::uint8_t> key) {
    std::array<std::uint8_t, BlockSize> block{};
    if (key.size() > BlockSize) {
        const auto digested = Hash::hash(key);
        std::memcpy(block.data(), digested.data(), digested.size());
    } else {
        std::memcpy(block.data(), key.data(), key.size());
    }
    return block;
}

template <std::size_t BlockSize, typename Tag>
std::array<std::uint8_t, BlockSize> mask_key(const std::array<std::uint8_t, BlockSize>& key, std::uint8_t pad) {
    std::array<std::uint8_t, BlockSize> out{};
    for (std::size_t i = 0; i < BlockSize; ++i) {
        out[i] = static_cast<std::uint8_t>(key[i] ^ pad);
    }
    return out;
}

}  // namespace

// ---------------------------------------------------------------- HMAC-SHA256

hmac_sha256_ctx::hmac_sha256_ctx(std::span<const std::uint8_t> key) {
    auto padded = normalize_key<64, sha256, hmac_sha256_tag>(key);
    auto inner_key = mask_key<64, hmac_sha256_tag>(padded, 0x36);
    auto outer_key = mask_key<64, hmac_sha256_tag>(padded, 0x5C);
    std::memcpy(outer_key_.data(), outer_key.data(), outer_key_.size());
    inner_.update(inner_key);
    outer_.update(outer_key_);
    detail::secure_clear(padded.data(), padded.size());
    detail::secure_clear(inner_key.data(), inner_key.size());
    detail::secure_clear(outer_key.data(), outer_key.size());
}

hmac_sha256_ctx::~hmac_sha256_ctx() noexcept {
    detail::secure_clear(outer_key_.data(), outer_key_.size());
}

void hmac_sha256_ctx::update(std::span<const std::uint8_t> data) {
    if (finished_) {
        throw std::logic_error("hmac_sha256_ctx::update called after finish");
    }
    inner_.update(data);
}

hmac_sha256_tag hmac_sha256_ctx::finish() {
    if (finished_) {
        throw std::logic_error("hmac_sha256_ctx::finish called twice");
    }
    finished_ = true;
    const sha256_digest inner = inner_.finish();
    outer_.update(inner);
    hmac_sha256_tag tag = outer_.finish();
    detail::secure_clear(outer_key_.data(), outer_key_.size());
    return tag;
}

hmac_sha256_tag hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    hmac_sha256_ctx ctx(key);
    ctx.update(data);
    return ctx.finish();
}

// ---------------------------------------------------------------- HMAC-SHA384

hmac_sha384_ctx::hmac_sha384_ctx(std::span<const std::uint8_t> key) {
    auto padded = normalize_key<128, sha384, hmac_sha384_tag>(key);
    auto inner_key = mask_key<128, hmac_sha384_tag>(padded, 0x36);
    auto outer_key = mask_key<128, hmac_sha384_tag>(padded, 0x5C);
    std::memcpy(outer_key_.data(), outer_key.data(), outer_key_.size());
    inner_.update(inner_key);
    outer_.update(outer_key_);
    detail::secure_clear(padded.data(), padded.size());
    detail::secure_clear(inner_key.data(), inner_key.size());
    detail::secure_clear(outer_key.data(), outer_key.size());
}

hmac_sha384_ctx::~hmac_sha384_ctx() noexcept {
    detail::secure_clear(outer_key_.data(), outer_key_.size());
}

void hmac_sha384_ctx::update(std::span<const std::uint8_t> data) {
    if (finished_) {
        throw std::logic_error("hmac_sha384_ctx::update called after finish");
    }
    inner_.update(data);
}

hmac_sha384_tag hmac_sha384_ctx::finish() {
    if (finished_) {
        throw std::logic_error("hmac_sha384_ctx::finish called twice");
    }
    finished_ = true;
    const sha384_digest inner = inner_.finish();
    outer_.update(inner);
    hmac_sha384_tag tag = outer_.finish();
    detail::secure_clear(outer_key_.data(), outer_key_.size());
    return tag;
}

hmac_sha384_tag hmac_sha384(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    hmac_sha384_ctx ctx(key);
    ctx.update(data);
    return ctx.finish();
}

// ---------------------------------------------------------------- HMAC-SHA512

hmac_sha512_ctx::hmac_sha512_ctx(std::span<const std::uint8_t> key) {
    auto padded = normalize_key<128, sha512, hmac_sha512_tag>(key);
    auto inner_key = mask_key<128, hmac_sha512_tag>(padded, 0x36);
    auto outer_key = mask_key<128, hmac_sha512_tag>(padded, 0x5C);
    std::memcpy(outer_key_.data(), outer_key.data(), outer_key_.size());
    inner_.update(inner_key);
    outer_.update(outer_key_);
    detail::secure_clear(padded.data(), padded.size());
    detail::secure_clear(inner_key.data(), inner_key.size());
    detail::secure_clear(outer_key.data(), outer_key.size());
}

hmac_sha512_ctx::~hmac_sha512_ctx() noexcept {
    detail::secure_clear(outer_key_.data(), outer_key_.size());
}

void hmac_sha512_ctx::update(std::span<const std::uint8_t> data) {
    if (finished_) {
        throw std::logic_error("hmac_sha512_ctx::update called after finish");
    }
    inner_.update(data);
}

hmac_sha512_tag hmac_sha512_ctx::finish() {
    if (finished_) {
        throw std::logic_error("hmac_sha512_ctx::finish called twice");
    }
    finished_ = true;
    const sha512_digest inner = inner_.finish();
    outer_.update(inner);
    hmac_sha512_tag tag = outer_.finish();
    detail::secure_clear(outer_key_.data(), outer_key_.size());
    return tag;
}

hmac_sha512_tag hmac_sha512(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    hmac_sha512_ctx ctx(key);
    ctx.update(data);
    return ctx.finish();
}

}  // namespace crypto_static_lib





