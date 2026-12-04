#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace crypto_static_lib {

using sha3_256_digest = std::array<std::uint8_t, 32>;
using sha3_384_digest = std::array<std::uint8_t, 48>;
using sha3_512_digest = std::array<std::uint8_t, 64>;

class sha3_256 {
public:
    sha3_256() noexcept;
    void update(std::span<const std::uint8_t> data);
    sha3_256_digest finish() noexcept;
    static sha3_256_digest hash(std::span<const std::uint8_t> data);

private:
    std::array<std::uint64_t, 25> state_{};
    std::array<std::uint8_t, 136> buffer_{};
    std::size_t buffered_ = 0;
    bool finished_ = false;
    sha3_256_digest cached_{};
};

class sha3_384 {
public:
    sha3_384() noexcept;
    void update(std::span<const std::uint8_t> data);
    sha3_384_digest finish() noexcept;
    static sha3_384_digest hash(std::span<const std::uint8_t> data);

private:
    std::array<std::uint64_t, 25> state_{};
    std::array<std::uint8_t, 104> buffer_{};
    std::size_t buffered_ = 0;
    bool finished_ = false;
    sha3_384_digest cached_{};
};

class sha3_512 {
public:
    sha3_512() noexcept;
    void update(std::span<const std::uint8_t> data);
    sha3_512_digest finish() noexcept;
    static sha3_512_digest hash(std::span<const std::uint8_t> data);

private:
    std::array<std::uint64_t, 25> state_{};
    std::array<std::uint8_t, 72> buffer_{};
    std::size_t buffered_ = 0;
    bool finished_ = false;
    sha3_512_digest cached_{};
};

/// SHAKE128 XOF: `squeeze(0)` is a no-op; the first `squeeze(n > 0)` finalizes.
class shake128 {
public:
    shake128() noexcept;
    void update(std::span<const std::uint8_t> data);
    std::vector<std::uint8_t> squeeze(std::size_t length);

private:
    std::array<std::uint64_t, 25> state_{};
    std::array<std::uint8_t, 168> buffer_{};
    std::size_t buffered_ = 0;
    std::size_t squeeze_offset_ = 0;
    bool finalized_ = false;
};

class shake256 {
public:
    shake256() noexcept;
    void update(std::span<const std::uint8_t> data);
    std::vector<std::uint8_t> squeeze(std::size_t length);
    /// Writes exactly `out.size()` bytes into a caller buffer without allocating.
    void squeeze(std::span<std::uint8_t> out);

private:
    std::array<std::uint64_t, 25> state_{};
    std::array<std::uint8_t, 136> buffer_{};
    std::size_t buffered_ = 0;
    std::size_t squeeze_offset_ = 0;
    bool finalized_ = false;
};

}  // namespace crypto_static_lib
