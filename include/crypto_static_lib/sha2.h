#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace crypto_static_lib {

using sha256_digest = std::array<std::uint8_t, 32>;
using sha384_digest = std::array<std::uint8_t, 48>;
using sha512_digest = std::array<std::uint8_t, 64>;

/// SHA-256 (FIPS 180-4). `finish` is idempotent; `update` after it throws logic_error.
class sha256 {
public:
    sha256() noexcept;
    /// Wipes the internal chaining state and buffer.
    ~sha256() noexcept;
    sha256(const sha256&) = default;
    sha256& operator=(const sha256&) = default;
    sha256(sha256&&) = default;
    sha256& operator=(sha256&&) = default;
    void update(std::span<const std::uint8_t> data);
    sha256_digest finish() noexcept;
    static sha256_digest hash(std::span<const std::uint8_t> data);

private:
    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buffer_{};
    std::size_t buffered_ = 0;
    std::uint64_t total_bytes_ = 0;
    bool finished_ = false;
};

class sha384 {
public:
    sha384() noexcept;
    ~sha384() noexcept;
    sha384(const sha384&) = default;
    sha384& operator=(const sha384&) = default;
    sha384(sha384&&) = default;
    sha384& operator=(sha384&&) = default;
    void update(std::span<const std::uint8_t> data);
    sha384_digest finish() noexcept;
    static sha384_digest hash(std::span<const std::uint8_t> data);

private:
    std::array<std::uint64_t, 8> state_{};
    std::array<std::uint8_t, 128> buffer_{};
    std::size_t buffered_ = 0;
    std::uint64_t total_bytes_ = 0;
    bool finished_ = false;
};

class sha512 {
public:
    sha512() noexcept;
    ~sha512() noexcept;
    sha512(const sha512&) = default;
    sha512& operator=(const sha512&) = default;
    sha512(sha512&&) = default;
    sha512& operator=(sha512&&) = default;
    void update(std::span<const std::uint8_t> data);
    sha512_digest finish() noexcept;
    static sha512_digest hash(std::span<const std::uint8_t> data);

private:
    std::array<std::uint64_t, 8> state_{};
    std::array<std::uint8_t, 128> buffer_{};
    std::size_t buffered_ = 0;
    std::uint64_t total_bytes_ = 0;
    bool finished_ = false;
};

}  // namespace crypto_static_lib
