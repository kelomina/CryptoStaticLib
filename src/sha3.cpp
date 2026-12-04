#include <crypto_static_lib/sha3.h>

#include <cstring>
#include <stdexcept>

#include "byte_order.h"
#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

constexpr std::uint64_t kRoundConstants[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

constexpr int kRho[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                          27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
constexpr int kPi[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                         15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};

inline std::uint64_t rotl64(std::uint64_t v, int shift) noexcept {
    return (v << shift) | (v >> (64 - shift));
}

void keccak_f1600(std::uint64_t a[25]) noexcept {
    for (int round = 0; round < 24; ++round) {
        // theta
        std::uint64_t c[5];
        for (int x = 0; x < 5; ++x) {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for (int x = 0; x < 5; ++x) {
            const std::uint64_t d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
            for (int y = 0; y < 25; y += 5) {
                a[x + y] ^= d;
            }
        }
        // rho and pi
        std::uint64_t current = a[1];
        for (int i = 0; i < 24; ++i) {
            const int j = kPi[i];
            const std::uint64_t next = a[j];
            a[j] = rotl64(current, kRho[i]);
            current = next;
        }
        // chi
        for (int y = 0; y < 25; y += 5) {
            std::uint64_t t[5];
            for (int x = 0; x < 5; ++x) {
                t[x] = a[x + y];
            }
            for (int x = 0; x < 5; ++x) {
                a[x + y] = t[x] ^ (~t[(x + 1) % 5] & t[(x + 2) % 5]);
            }
        }
        // iota
        a[0] ^= kRoundConstants[round];
    }
}

void absorb_rates(std::array<std::uint64_t, 25>& state, std::span<const std::uint8_t> block, std::size_t rate) noexcept {
    const std::size_t lanes = rate / 8;
    for (std::size_t i = 0; i < lanes; ++i) {
        state[i] ^= detail::load_le64(block.data() + 8 * i);
    }
    keccak_f1600(state.data());
}

/// sponges all buffered bytes, pads with the domain suffix and the final bit.
void finalize_rate(std::array<std::uint64_t, 25>& state, std::span<const std::uint8_t> buffered,
                   std::size_t rate, std::uint8_t domain) noexcept {
    std::array<std::uint8_t, 200> tail{};
    std::memcpy(tail.data(), buffered.data(), buffered.size());
    tail[buffered.size()] = domain;
    tail[rate - 1] |= 0x80;
    absorb_rates(state, std::span<const std::uint8_t>(tail.data(), rate), rate);
    detail::secure_clear(tail.data(), tail.size());
}

template <std::size_t Rate, typename State>
void absorb_stream(State& state, std::array<std::uint8_t, Rate>& buffer, std::size_t& buffered,
                   std::span<const std::uint8_t> data) {
    while (!data.empty()) {
        const std::size_t take = std::min<std::size_t>(Rate - buffered, data.size());
        std::memcpy(buffer.data() + buffered, data.data(), take);
        buffered += take;
        data = data.subspan(take);
        if (buffered == Rate) {
            absorb_rates(state, std::span<const std::uint8_t>(buffer.data(), Rate), Rate);
            buffered = 0;
        }
    }
}

}  // namespace

// ---------------------------------------------------------------- SHA3-256

sha3_256::sha3_256() noexcept : state_{} {}

void sha3_256::update(std::span<const std::uint8_t> data) {
    if (finished_) {
        throw std::logic_error("sha3_256::update called after finish");
    }
    absorb_stream<136>(state_, buffer_, buffered_, data);
}

sha3_256_digest sha3_256::finish() noexcept {
    if (!finished_) {
        finalize_rate(state_, std::span<const std::uint8_t>(buffer_.data(), buffered_), 136, 0x06);
        for (std::size_t i = 0; i < cached_.size() / 8; ++i) {
            detail::store_le64(cached_.data() + 8 * i, state_[i]);
        }
        finished_ = true;
        detail::secure_clear(buffer_.data(), buffer_.size());
    }
    return cached_;
}

sha3_256_digest sha3_256::hash(std::span<const std::uint8_t> data) {
    sha3_256 instance;
    instance.update(data);
    return instance.finish();
}

// ---------------------------------------------------------------- SHA3-384

sha3_384::sha3_384() noexcept : state_{} {}

void sha3_384::update(std::span<const std::uint8_t> data) {
    if (finished_) {
        throw std::logic_error("sha3_384::update called after finish");
    }
    absorb_stream<104>(state_, buffer_, buffered_, data);
}

sha3_384_digest sha3_384::finish() noexcept {
    if (!finished_) {
        finalize_rate(state_, std::span<const std::uint8_t>(buffer_.data(), buffered_), 104, 0x06);
        for (std::size_t i = 0; i < cached_.size() / 8; ++i) {
            detail::store_le64(cached_.data() + 8 * i, state_[i]);
        }
        finished_ = true;
        detail::secure_clear(buffer_.data(), buffer_.size());
    }
    return cached_;
}

sha3_384_digest sha3_384::hash(std::span<const std::uint8_t> data) {
    sha3_384 instance;
    instance.update(data);
    return instance.finish();
}

// ---------------------------------------------------------------- SHA3-512

sha3_512::sha3_512() noexcept : state_{} {}

void sha3_512::update(std::span<const std::uint8_t> data) {
    if (finished_) {
        throw std::logic_error("sha3_512::update called after finish");
    }
    absorb_stream<72>(state_, buffer_, buffered_, data);
}

sha3_512_digest sha3_512::finish() noexcept {
    if (!finished_) {
        finalize_rate(state_, std::span<const std::uint8_t>(buffer_.data(), buffered_), 72, 0x06);
        for (std::size_t i = 0; i < cached_.size() / 8; ++i) {
            detail::store_le64(cached_.data() + 8 * i, state_[i]);
        }
        finished_ = true;
        detail::secure_clear(buffer_.data(), buffer_.size());
    }
    return cached_;
}

sha3_512_digest sha3_512::hash(std::span<const std::uint8_t> data) {
    sha3_512 instance;
    instance.update(data);
    return instance.finish();
}

// ---------------------------------------------------------------- SHAKE128

shake128::shake128() noexcept : state_{} {}

void shake128::update(std::span<const std::uint8_t> data) {
    if (finalized_) {
        throw std::logic_error("shake128::update called after squeeze");
    }
    absorb_stream<168>(state_, buffer_, buffered_, data);
}

std::vector<std::uint8_t> shake128::squeeze(std::size_t length) {
    if (length == 0) {
        return {};
    }
    if (!finalized_) {
        finalize_rate(state_, std::span<const std::uint8_t>(buffer_.data(), buffered_), 168, 0x1F);
        detail::secure_clear(buffer_.data(), buffer_.size());
        squeeze_offset_ = 0;
        finalized_ = true;
    }
    std::vector<std::uint8_t> out(length);
    for (std::size_t i = 0; i < length; ++i) {
        if (squeeze_offset_ == 168) {
            keccak_f1600(state_.data());
            squeeze_offset_ = 0;
        }
        const std::size_t index = squeeze_offset_++;
        out[i] = static_cast<std::uint8_t>(state_[index / 8] >> (8 * (index % 8)));
    }
    return out;
}

// ---------------------------------------------------------------- SHAKE256

shake256::shake256() noexcept : state_{} {}

void shake256::update(std::span<const std::uint8_t> data) {
    if (finalized_) {
        throw std::logic_error("shake256::update called after squeeze");
    }
    absorb_stream<136>(state_, buffer_, buffered_, data);
}

std::vector<std::uint8_t> shake256::squeeze(std::size_t length) {
    std::vector<std::uint8_t> out(length);
    squeeze(std::span<std::uint8_t>(out.data(), out.size()));
    return out;
}

void shake256::squeeze(std::span<std::uint8_t> out) {
    if (out.empty()) {
        return;
    }
    if (!finalized_) {
        finalize_rate(state_, std::span<const std::uint8_t>(buffer_.data(), buffered_), 136, 0x1F);
        detail::secure_clear(buffer_.data(), buffer_.size());
        squeeze_offset_ = 0;
        finalized_ = true;
    }
    for (std::size_t i = 0; i < out.size(); ++i) {
        if (squeeze_offset_ == 136) {
            keccak_f1600(state_.data());
            squeeze_offset_ = 0;
        }
        const std::size_t index = squeeze_offset_++;
        out[i] = static_cast<std::uint8_t>(state_[index / 8] >> (8 * (index % 8)));
    }
}

}  // namespace crypto_static_lib

