#include "blake2b.h"

#include <array>
#include <cstring>
#include <vector>

#include "byte_order.h"
#include "secure_clear.h"

namespace crypto_static_lib::detail {
namespace {

constexpr std::array<std::uint64_t, 8> kIv = {
    0x6A09E667F3BCC908ULL, 0xBB67AE8584CAA73BULL, 0x3C6EF372FE94F82BULL, 0xA54FF53A5F1D36F1ULL,
    0x510E527FADE682D1ULL, 0x9B05688C2B3E6C1FULL, 0x1F83D9ABFB41BD6BULL, 0x5BE0CD19137E2179ULL,
};

constexpr std::uint8_t kSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

inline std::uint64_t rotr64(std::uint64_t v, int shift) noexcept {
    return (v >> shift) | (v << (64 - shift));
}

void mix(std::uint64_t v[16], int a, int b, int c, int d, std::uint64_t x, std::uint64_t y) noexcept {
    v[a] = v[a] + v[b] + x;
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = v[c] + v[d];
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = v[a] + v[b] + y;
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = rotr64(v[b] ^ v[c], 63);
}

class blake2b_state {
public:
    explicit blake2b_state(std::size_t outlen, const std::uint8_t* key, std::size_t keylen) noexcept {
        h_ = kIv;
        h_[0] ^= 0x01010000ULL ^ (static_cast<std::uint64_t>(keylen) << 8) ^ static_cast<std::uint64_t>(outlen);
        outlen_ = outlen;
        if (keylen > 0) {
            std::array<std::uint8_t, 128> block{};
            std::memcpy(block.data(), key, keylen);
            counters_[0] = 128;
            compress(block.data(), true);
            secure_clear(block.data(), block.size());
        }
    }

    ~blake2b_state() noexcept {
        secure_clear(h_.data(), sizeof(h_));
        secure_clear(buffer_.data(), buffer_.size());
        secure_clear(counters_.data(), sizeof(counters_));
    }

    void update(const std::uint8_t* in, std::size_t len) noexcept {
        if (len == 0) {
            return;
        }
        while (len > 0) {
            if (buffered_ == 128 && len > 0) {
                counters_[0] += 128;
                compress(buffer_.data(), false);
                buffered_ = 0;
            }
            const std::size_t take = std::min<std::size_t>(128 - buffered_, len);
            std::memcpy(buffer_.data() + buffered_, in, take);
            buffered_ += take;
            in += take;
            len -= take;
        }
    }

    void final(std::uint8_t* out) noexcept {
        counters_[0] += buffered_;
        std::memset(buffer_.data() + buffered_, 0, 128 - buffered_);
        compress(buffer_.data(), true);
        std::array<std::uint8_t, 64> full{};
        for (int i = 0; i < 8; ++i) {
            store_le64(full.data() + 8 * i, h_[i]);
        }
        std::memcpy(out, full.data(), outlen_);
        secure_clear(full.data(), full.size());
    }

private:
    void compress(const std::uint8_t block[128], bool last) noexcept {
        std::uint64_t m[16];
        for (int i = 0; i < 16; ++i) {
            m[i] = load_le64(block + 8 * i);
        }
        std::uint64_t v[16];
        for (int i = 0; i < 8; ++i) {
            v[i] = h_[i];
            v[i + 8] = kIv[i];
        }
        v[12] ^= counters_[0];
        v[13] ^= counters_[1];
        if (last) {
            v[14] = ~v[14];
        }
        for (int round = 0; round < 12; ++round) {
            const std::uint8_t* s = kSigma[round];
            mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (int i = 0; i < 8; ++i) {
            h_[i] ^= v[i] ^ v[i + 8];
        }
        secure_clear(v, sizeof(v));
        secure_clear(m, sizeof(m));
    }

    std::array<std::uint64_t, 8> h_{};
    std::array<std::uint64_t, 2> counters_{};
    std::array<std::uint8_t, 128> buffer_{};
    std::size_t buffered_ = 0;
    std::size_t outlen_ = 64;
};

}  // namespace

void blake2b_512(const std::uint8_t* in, std::size_t len, const std::uint8_t* key, std::size_t keylen,
                 std::uint8_t out[64]) {
    blake2b_state state(64, key, keylen);
    state.update(in, len);
    state.final(out);
}

void blake2b_hash(std::size_t outlen, const std::uint8_t* in, std::size_t len, std::uint8_t* out) {
    blake2b_state state(outlen, nullptr, 0);
    state.update(in, len);
    state.final(out);
}

void argon2_h_prime(const std::uint8_t* in, std::size_t len, std::uint8_t* out, std::size_t outlen) {
    std::vector<std::uint8_t> input;
    input.reserve(4 + len + 4);
    std::array<std::uint8_t, 4> prefix{};
    store_le32(prefix.data(), static_cast<std::uint32_t>(outlen));
    input.insert(input.end(), prefix.begin(), prefix.end());
    input.insert(input.end(), in, in + len);
    input.resize(input.size() + 4);

    if (outlen <= 64) {
        blake2b_hash(outlen, input.data(), input.size() - 4, out);
        secure_clear(input.data(), input.size());
        return;
    }

    // RFC 9106: r = ceil(outlen/32) - 2 chained 64-byte hashes over LE32(len)||A then the prior digest.
    constexpr std::size_t chunk = 32;
    const std::size_t blocks = (outlen + chunk - 1) / chunk - 2;
    std::array<std::uint8_t, 64> digest{};
    blake2b_hash(64, input.data(), input.size() - 4, digest.data());
    std::memcpy(out, digest.data(), chunk);
    std::size_t produced = chunk;
    while (outlen - produced > 64) {
        std::array<std::uint8_t, 64> previous = digest;
        blake2b_hash(64, previous.data(), previous.size(), digest.data());
        std::memcpy(out + produced, digest.data(), chunk);
        produced += chunk;
        secure_clear(previous.data(), previous.size());
    }
    blake2b_hash(outlen - produced, digest.data(), digest.size(), out + produced);
    secure_clear(digest.data(), digest.size());
    secure_clear(input.data(), input.size());
}

}  // namespace crypto_static_lib::detail





