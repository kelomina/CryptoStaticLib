#include <crypto_static_lib/chacha20poly1305.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

#include "byte_order.h"
#include "ct_compare.h"
#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

using detail::load_le32;
using detail::store_le32;
using detail::store_le64;

constexpr std::size_t kKeySize = 32;
constexpr std::size_t kBlockSize = 64;
constexpr std::size_t kTagSize = 16;

std::uint32_t rotl32(std::uint32_t v, int shift) noexcept {
    return static_cast<std::uint32_t>((v << shift) | (v >> (32 - shift)));
}

void quarter_round(std::uint32_t& a, std::uint32_t& b, std::uint32_t& c, std::uint32_t& d) noexcept {
    a += b;
    d ^= a;
    d = rotl32(d, 16);
    c += d;
    b ^= c;
    b = rotl32(b, 12);
    a += b;
    d ^= a;
    d = rotl32(d, 8);
    c += d;
    b ^= c;
    b = rotl32(b, 7);
}

void run_rounds(std::uint32_t x[16]) noexcept {
    for (int round = 0; round < 10; ++round) {
        quarter_round(x[0], x[4], x[8], x[12]);
        quarter_round(x[1], x[5], x[9], x[13]);
        quarter_round(x[2], x[6], x[10], x[14]);
        quarter_round(x[3], x[7], x[11], x[15]);
        quarter_round(x[0], x[5], x[10], x[15]);
        quarter_round(x[1], x[6], x[11], x[12]);
        quarter_round(x[2], x[7], x[8], x[13]);
        quarter_round(x[3], x[4], x[9], x[14]);
    }
}

/// ChaCha20 block function (RFC 8439 section 2.3).
void chacha20_block(const std::uint8_t key[kKeySize], std::uint32_t counter, const std::uint8_t nonce[12],
                    std::uint8_t out[kBlockSize]) noexcept {
    std::uint32_t initial[16];
    initial[0] = 0x61707865u;
    initial[1] = 0x3320646Eu;
    initial[2] = 0x79622D32u;
    initial[3] = 0x6B206574u;
    for (int i = 0; i < 8; ++i) {
        initial[4 + i] = load_le32(key + 4 * i);
    }
    initial[12] = counter;
    for (int i = 0; i < 3; ++i) {
        initial[13 + i] = load_le32(nonce + 4 * i);
    }
    std::uint32_t working[16];
    std::memcpy(working, initial, sizeof(working));
    run_rounds(working);
    for (int i = 0; i < 16; ++i) {
        store_le32(out + 4 * i, working[i] + initial[i]);
    }
    detail::secure_clear(working, sizeof(working));
    detail::secure_clear(initial, sizeof(initial));
}

/// HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha-03 section 2.2).
void hchacha20(const std::uint8_t key[kKeySize], const std::uint8_t nonce16[16], std::uint8_t out[kKeySize]) noexcept {
    std::uint32_t x[16];
    x[0] = 0x61707865u;
    x[1] = 0x3320646Eu;
    x[2] = 0x79622D32u;
    x[3] = 0x6B206574u;
    for (int i = 0; i < 8; ++i) {
        x[4 + i] = load_le32(key + 4 * i);
    }
    for (int i = 0; i < 4; ++i) {
        x[12 + i] = load_le32(nonce16 + 4 * i);
    }
    run_rounds(x);
    for (int i = 0; i < 4; ++i) {
        store_le32(out + 4 * i, x[i]);
        store_le32(out + 16 + 4 * i, x[12 + i]);
    }
    detail::secure_clear(x, sizeof(x));
}

void chacha20_xor(const std::uint8_t key[kKeySize], std::uint32_t counter, const std::uint8_t nonce[12],
                  std::span<const std::uint8_t> input, std::uint8_t* out) noexcept {
    std::uint8_t stream[kBlockSize];
    for (std::size_t offset = 0; offset < input.size(); offset += kBlockSize) {
        chacha20_block(key, counter + static_cast<std::uint32_t>(offset / kBlockSize), nonce, stream);
        const std::size_t chunk = std::min<std::size_t>(kBlockSize, input.size() - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ stream[i]);
        }
    }
    detail::secure_clear(stream, sizeof(stream));
}

/// Poly1305 (RFC 8439 section 2.5) with five 26-bit limbs; input is full 16-byte blocks.
class poly1305_state {
public:
    explicit poly1305_state(const std::uint8_t key[32]) noexcept {
        r_[0] = load_le32(key + 0) & 0x3FFFFFFu;
        r_[1] = (load_le32(key + 3) >> 2) & 0x3FFFF03u;
        r_[2] = (load_le32(key + 6) >> 4) & 0x3FFC0FFu;
        r_[3] = (load_le32(key + 9) >> 6) & 0x3F03FFFu;
        r_[4] = (load_le32(key + 12) >> 8) & 0x00FFFFFu;
        h_.fill(0);
        for (int i = 0; i < 4; ++i) {
            pad_[i] = load_le32(key + 16 + 4 * i);
        }
    }

    ~poly1305_state() noexcept {
        detail::secure_clear(r_.data(), r_.size() * sizeof(std::uint32_t));
        detail::secure_clear(h_.data(), h_.size() * sizeof(std::uint32_t));
        detail::secure_clear(pad_.data(), pad_.size());
    }

    poly1305_state(const poly1305_state&) = delete;
    poly1305_state& operator=(const poly1305_state&) = delete;

    /// AEAD form: every emitted block is complete, so the implicit high bit is set.
    void update_padded(std::span<const std::uint8_t> data) noexcept {
        std::array<std::uint8_t, 16> block{};
        std::size_t offset = 0;
        while (offset < data.size()) {
            const std::size_t chunk = std::min<std::size_t>(16, data.size() - offset);
            std::memset(block.data(), 0, block.size());
            std::memcpy(block.data(), data.data() + offset, chunk);
            absorb_block(block.data(), true);
            offset += chunk;
        }
    }

    /// AEAD form: one 16-byte block holding both 64-bit little-endian lengths.
    void update_lengths(std::uint64_t aad_len, std::uint64_t text_len) noexcept {
        std::array<std::uint8_t, 16> block{};
        store_le64(block.data(), aad_len);
        store_le64(block.data() + 8, text_len);
        absorb_block(block.data(), true);
    }

    /// Raw Poly1305: a full block carries the high bit, a partial one does not.
    void update_message(std::span<const std::uint8_t> data) noexcept {
        std::array<std::uint8_t, 16> block{};
        std::size_t offset = 0;
        while (offset < data.size()) {
            const std::size_t chunk = std::min<std::size_t>(16, data.size() - offset);
            const bool full = chunk == 16;
            std::memset(block.data(), 0, block.size());
            std::memcpy(block.data(), data.data() + offset, chunk);
            if (!full) {
                block[chunk] = 0x01;
            }
            absorb_block(block.data(), full);
            offset += chunk;
        }
    }

    void finish(std::uint8_t out[kTagSize]) noexcept {
        std::uint32_t h0 = h_[0];
        std::uint32_t h1 = h_[1];
        std::uint32_t h2 = h_[2];
        std::uint32_t h3 = h_[3];
        std::uint32_t h4 = h_[4];

        std::uint32_t c = h1 >> 26;
        h1 &= 0x3FFFFFFu;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x3FFFFFFu;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x3FFFFFFu;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x3FFFFFFu;
        h0 += c * 5u;
        c = h0 >> 26;
        h0 &= 0x3FFFFFFu;
        h1 += c;

        // Compute h - p and select it only when h >= p.
        std::uint32_t g0 = h0 + 5u;
        c = g0 >> 26;
        g0 &= 0x3FFFFFFu;
        std::uint32_t g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x3FFFFFFu;
        std::uint32_t g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x3FFFFFFu;
        std::uint32_t g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x3FFFFFFu;
        const std::uint32_t g4 = h4 + c - (1u << 26);

        std::uint32_t mask = (g4 >> 31) - 1u;
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        const std::uint32_t g4m = g4 & mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4m;

        // Repack into 32-bit words and add the encrypted nonce.
        std::uint64_t f0 = (h0 | (h1 << 26)) & 0xFFFFFFFFu;
        std::uint64_t f1 = ((h1 >> 6) | (h2 << 20)) & 0xFFFFFFFFu;
        std::uint64_t f2 = ((h2 >> 12) | (h3 << 14)) & 0xFFFFFFFFu;
        std::uint64_t f3 = ((h3 >> 18) | (h4 << 8)) & 0xFFFFFFFFu;

        f0 += pad_[0];
        f1 += pad_[1] + (f0 >> 32);
        f2 += pad_[2] + (f1 >> 32);
        f3 += pad_[3] + (f2 >> 32);

        store_le32(out + 0, static_cast<std::uint32_t>(f0));
        store_le32(out + 4, static_cast<std::uint32_t>(f1));
        store_le32(out + 8, static_cast<std::uint32_t>(f2));
        store_le32(out + 12, static_cast<std::uint32_t>(f3));

        detail::secure_clear(&h0, sizeof(h0));
        detail::secure_clear(&h1, sizeof(h1));
        detail::secure_clear(&h2, sizeof(h2));
        detail::secure_clear(&h3, sizeof(h3));
        detail::secure_clear(&h4, sizeof(h4));
        detail::secure_clear(&f0, sizeof(f0));
        detail::secure_clear(&f1, sizeof(f1));
        detail::secure_clear(&f2, sizeof(f2));
        detail::secure_clear(&f3, sizeof(f3));
    }

private:
    void absorb_block(const std::uint8_t block[16], bool full) noexcept {
        const std::uint32_t r0 = r_[0];
        const std::uint32_t r1 = r_[1];
        const std::uint32_t r2 = r_[2];
        const std::uint32_t r3 = r_[3];
        const std::uint32_t r4 = r_[4];
        const std::uint32_t s1 = r1 * 5u;
        const std::uint32_t s2 = r2 * 5u;
        const std::uint32_t s3 = r3 * 5u;
        const std::uint32_t s4 = r4 * 5u;

        std::uint64_t d0 = static_cast<std::uint64_t>(h_[0]) + (load_le32(block + 0) & 0x3FFFFFFu);
        std::uint64_t d1 = static_cast<std::uint64_t>(h_[1]) + ((load_le32(block + 3) >> 2) & 0x3FFFFFFu);
        std::uint64_t d2 = static_cast<std::uint64_t>(h_[2]) + ((load_le32(block + 6) >> 4) & 0x3FFFFFFu);
        std::uint64_t d3 = static_cast<std::uint64_t>(h_[3]) + ((load_le32(block + 9) >> 6) & 0x3FFFFFFu);
        const std::uint32_t high = full ? (1u << 24) : 0u;
        std::uint64_t d4 = static_cast<std::uint64_t>(h_[4]) + ((load_le32(block + 12) >> 8) | high);

        const std::uint64_t m0 = d0 * r0 + d1 * s4 + d2 * s3 + d3 * s2 + d4 * s1;
        const std::uint64_t m1 = d0 * r1 + d1 * r0 + d2 * s4 + d3 * s3 + d4 * s2;
        const std::uint64_t m2 = d0 * r2 + d1 * r1 + d2 * r0 + d3 * s4 + d4 * s3;
        const std::uint64_t m3 = d0 * r3 + d1 * r2 + d2 * r1 + d3 * r0 + d4 * s4;
        const std::uint64_t m4 = d0 * r4 + d1 * r3 + d2 * r2 + d3 * r1 + d4 * r0;

        std::uint64_t carry = m0 >> 26;
        h_[0] = static_cast<std::uint32_t>(m0) & 0x3FFFFFFu;
        const std::uint64_t n1 = m1 + carry;
        carry = n1 >> 26;
        h_[1] = static_cast<std::uint32_t>(n1) & 0x3FFFFFFu;
        const std::uint64_t n2 = m2 + carry;
        carry = n2 >> 26;
        h_[2] = static_cast<std::uint32_t>(n2) & 0x3FFFFFFu;
        const std::uint64_t n3 = m3 + carry;
        carry = n3 >> 26;
        h_[3] = static_cast<std::uint32_t>(n3) & 0x3FFFFFFu;
        const std::uint64_t n4 = m4 + carry;
        carry = n4 >> 26;
        h_[4] = static_cast<std::uint32_t>(n4) & 0x3FFFFFFu;
        const std::uint64_t carry5 = carry * 5u + h_[0];
        h_[0] = static_cast<std::uint32_t>(carry5) & 0x3FFFFFFu;
        h_[1] += static_cast<std::uint32_t>(carry5 >> 26);
    }

    std::array<std::uint32_t, 5> r_{};
    std::array<std::uint32_t, 5> h_{};
    std::array<std::uint32_t, 4> pad_{};
};

std::array<std::uint8_t, kTagSize> poly1305_tag(const std::uint8_t one_time_key[32],
                                                std::span<const std::uint8_t> aad,
                                                std::span<const std::uint8_t> ciphertext) noexcept {
    poly1305_state mac(one_time_key);
    mac.update_padded(aad);
    mac.update_padded(ciphertext);
    mac.update_lengths(static_cast<std::uint64_t>(aad.size()), static_cast<std::uint64_t>(ciphertext.size()));
    std::array<std::uint8_t, kTagSize> tag{};
    mac.finish(tag.data());
    return tag;
}

/// Derive the IETF subkey and nonce from a 24-byte XChaCha nonce.
void derive_subkey(const std::array<std::uint8_t, 32>& key, std::span<const std::uint8_t, 24> nonce,
                   std::uint8_t subkey[32], std::uint8_t ietf_nonce[12]) noexcept {
    hchacha20(key.data(), nonce.data(), subkey);
    std::memset(ietf_nonce, 0, 4);
    std::memcpy(ietf_nonce + 4, nonce.data() + 16, 8);
}

}  // namespace

// ---------------------------------------------------------------- test hooks
// Declared by the test suite only; not part of the installed API.
namespace detail {

void chacha20_keystream_block(const std::uint8_t key[32], std::uint32_t counter,
                              const std::uint8_t nonce[12], std::uint8_t out[64]) noexcept {
    chacha20_block(key, counter, nonce, out);
}

void poly1305_oneshot(const std::uint8_t key[32], std::span<const std::uint8_t> message,
                      std::uint8_t out[16]) noexcept {
    poly1305_state mac(key);
    mac.update_message(message);
    mac.finish(out);
}

std::vector<std::uint8_t> chacha20poly1305_seal(const std::uint8_t key[32],
                                                std::span<const std::uint8_t, 12> nonce,
                                                std::span<const std::uint8_t> plaintext,
                                                std::span<const std::uint8_t> aad) {
    std::array<std::uint8_t, kBlockSize> block0{};
    chacha20_block(key, 0, nonce.data(), block0.data());
    std::vector<std::uint8_t> out(plaintext.size() + kTagSize);
    chacha20_xor(key, 1, nonce.data(), plaintext, out.data());
    const auto tag = poly1305_tag(block0.data(), aad, std::span<const std::uint8_t>(out.data(), plaintext.size()));
    std::memcpy(out.data() + plaintext.size(), tag.data(), kTagSize);
    detail::secure_clear(block0.data(), block0.size());
    detail::secure_clear(const_cast<std::uint8_t*>(tag.data()), tag.size());
    return out;
}

std::vector<std::uint8_t> chacha20poly1305_open(const std::uint8_t key[32],
                                                std::span<const std::uint8_t, 12> nonce,
                                                std::span<const std::uint8_t> in_and_tag,
                                                std::span<const std::uint8_t> aad) {
    if (in_and_tag.size() < kTagSize) {
        throw std::invalid_argument("ChaCha20-Poly1305 input shorter than the tag");
    }
    const std::size_t text_size = in_and_tag.size() - kTagSize;
    const std::span<const std::uint8_t> ciphertext = in_and_tag.first(text_size);
    const std::span<const std::uint8_t> tag = in_and_tag.last(kTagSize);

    std::array<std::uint8_t, kBlockSize> block0{};
    chacha20_block(key, 0, nonce.data(), block0.data());
    const auto expected = poly1305_tag(block0.data(), aad, ciphertext);
    const bool authentic = detail::ct_equal(std::span<const std::uint8_t>(expected), tag);
    detail::secure_clear(const_cast<std::uint8_t*>(expected.data()), expected.size());
    detail::secure_clear(block0.data(), block0.size());
    if (!authentic) {
        throw crypto_error("ChaCha20-Poly1305 authentication failed");
    }
    std::vector<std::uint8_t> out(text_size);
    chacha20_xor(key, 1, nonce.data(), ciphertext, out.data());
    return out;
}

}  // namespace detail

std::vector<std::uint8_t> chacha20_xcrypt(const std::array<std::uint8_t, 32>& key,
                                          std::span<const std::uint8_t, 12> nonce,
                                          std::uint32_t counter,
                                          std::span<const std::uint8_t> input) {
    constexpr std::uint64_t kCounterSpace = 0x100000000ull;
    const std::uint64_t blocks =
        (static_cast<std::uint64_t>(input.size()) + kBlockSize - 1) / kBlockSize;
    if (blocks > kCounterSpace - counter) {
        throw std::invalid_argument("ChaCha20 counter range exceeds 2^32 blocks");
    }
    std::vector<std::uint8_t> out(input.size());
    chacha20_xor(key.data(), counter, nonce.data(), input, out.data());
    return out;
}

std::vector<std::uint8_t> chacha20poly1305_seal(const std::array<std::uint8_t, 32>& key,
                                                std::span<const std::uint8_t, 12> nonce,
                                                std::span<const std::uint8_t> plaintext,
                                                std::span<const std::uint8_t> aad) {
    return detail::chacha20poly1305_seal(key.data(), nonce, plaintext, aad);
}

std::vector<std::uint8_t> chacha20poly1305_open(const std::array<std::uint8_t, 32>& key,
                                                std::span<const std::uint8_t, 12> nonce,
                                                std::span<const std::uint8_t> in_and_tag,
                                                std::span<const std::uint8_t> aad) {
    return detail::chacha20poly1305_open(key.data(), nonce, in_and_tag, aad);
}

std::vector<std::uint8_t> xchacha20poly1305_seal(const std::array<std::uint8_t, 32>& key,
                                                 std::span<const std::uint8_t, 24> nonce,
                                                 std::span<const std::uint8_t> plaintext,
                                                 std::span<const std::uint8_t> aad) {
    std::array<std::uint8_t, 32> subkey{};
    std::array<std::uint8_t, 12> ietf_nonce{};
    derive_subkey(key, nonce, subkey.data(), ietf_nonce.data());

    std::array<std::uint8_t, kBlockSize> block0{};
    chacha20_block(subkey.data(), 0, ietf_nonce.data(), block0.data());

    std::vector<std::uint8_t> out(plaintext.size() + kTagSize);
    chacha20_xor(subkey.data(), 1, ietf_nonce.data(), plaintext, out.data());

    const auto tag = poly1305_tag(block0.data(), aad, std::span<const std::uint8_t>(out.data(), plaintext.size()));
    std::memcpy(out.data() + plaintext.size(), tag.data(), kTagSize);

    detail::secure_clear(subkey.data(), subkey.size());
    detail::secure_clear(block0.data(), block0.size());
    detail::secure_clear(const_cast<std::uint8_t*>(tag.data()), tag.size());
    return out;
}

std::vector<std::uint8_t> xchacha20poly1305_open(const std::array<std::uint8_t, 32>& key,
                                                 std::span<const std::uint8_t, 24> nonce,
                                                 std::span<const std::uint8_t> in_and_tag,
                                                 std::span<const std::uint8_t> aad) {
    if (in_and_tag.size() < kTagSize) {
        throw std::invalid_argument("XChaCha20-Poly1305 input shorter than the tag");
    }
    const std::size_t text_size = in_and_tag.size() - kTagSize;
    const std::span<const std::uint8_t> ciphertext = in_and_tag.first(text_size);
    const std::span<const std::uint8_t> tag = in_and_tag.last(kTagSize);

    std::array<std::uint8_t, 32> subkey{};
    std::array<std::uint8_t, 12> ietf_nonce{};
    derive_subkey(key, nonce, subkey.data(), ietf_nonce.data());

    std::array<std::uint8_t, kBlockSize> block0{};
    chacha20_block(subkey.data(), 0, ietf_nonce.data(), block0.data());

    const auto expected = poly1305_tag(block0.data(), aad, ciphertext);
    const bool authentic = detail::ct_equal(std::span<const std::uint8_t>(expected), tag);
    detail::secure_clear(const_cast<std::uint8_t*>(expected.data()), expected.size());
    if (!authentic) {
        detail::secure_clear(subkey.data(), subkey.size());
        detail::secure_clear(block0.data(), block0.size());
        throw crypto_error("XChaCha20-Poly1305 authentication failed");
    }

    std::vector<std::uint8_t> out(text_size);
    chacha20_xor(subkey.data(), 1, ietf_nonce.data(), ciphertext, out.data());
    detail::secure_clear(subkey.data(), subkey.size());
    detail::secure_clear(block0.data(), block0.size());
    return out;
}

}  // namespace crypto_static_lib





