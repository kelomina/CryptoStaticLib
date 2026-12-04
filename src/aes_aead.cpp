#include <crypto_static_lib/aes.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "aes_internal.h"
#include "byte_order.h"
#include "ct_compare.h"
#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

using detail::aes256_round_keys;
using detail::decrypt_block_raw;
using detail::encrypt_block_raw;

constexpr std::size_t kBlockSize = 16;
constexpr std::size_t kGcmNonceSize = 12;
constexpr std::size_t kCcmNonceSize = 12;
constexpr std::size_t kCcmTagMax = 16;
constexpr std::size_t kCcmLengthField = 3;  // L = 3 fixed.
constexpr std::size_t kCcmLengthMax = 0xFFFFFF;
constexpr std::uint64_t kCcmLengthMask = 0xFFFFFF;

void xor_block(std::uint8_t* dst, const std::uint8_t* src) noexcept {
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        dst[i] ^= src[i];
    }
}

void require_tag_length(std::size_t tag_len, std::size_t lo, std::size_t hi, const char* mode) {
    if (tag_len < lo || tag_len > hi) {
        throw std::invalid_argument(std::string(mode) + " tag length out of range");
    }
}

void require_ccm_tag_length(std::size_t tag_len) {
    if (tag_len < 4 || tag_len > kCcmTagMax || tag_len % 2 != 0) {
        throw std::invalid_argument("CCM tag length must be an even value in [4, 16]");
    }
}

/// Increment the low 32 bits of a 128-bit big-endian counter block.
void increment_be32(std::uint8_t* counter) noexcept {
    for (std::size_t i = kBlockSize; i-- > kBlockSize - 4;) {
        if (++counter[i] != 0) {
            return;
        }
    }
}

// ---------------------------------------------------------------- GHASH

class ghash_state {
public:
    explicit ghash_state(const std::uint8_t h[16]) noexcept { std::memcpy(h_.data(), h, 16); }

    ~ghash_state() noexcept { detail::secure_clear(acc_.data(), acc_.size()); }

    ghash_state(const ghash_state&) = delete;
    ghash_state& operator=(const ghash_state&) = delete;

    void absorb(const std::uint8_t block[16]) noexcept {
        xor_block(acc_.data(), block);
        multiply();
    }

    void absorb_padded(std::span<const std::uint8_t> data) noexcept {
        std::array<std::uint8_t, kBlockSize> scratch{};
        std::size_t offset = 0;
        while (offset + kBlockSize <= data.size()) {
            absorb(data.data() + offset);
            offset += kBlockSize;
        }
        if (offset < data.size()) {
            std::memset(scratch.data(), 0, kBlockSize);
            std::memcpy(scratch.data(), data.data() + offset, data.size() - offset);
            absorb(scratch.data());
        }
    }

    void absorb_lengths(std::uint64_t aad_bits, std::uint64_t text_bits) noexcept {
        std::array<std::uint8_t, kBlockSize> block{};
        detail::store_be64(block.data(), aad_bits);
        detail::store_be64(block.data() + 8, text_bits);
        absorb(block.data());
    }

    void digest(std::uint8_t out[16]) const noexcept { std::memcpy(out, acc_.data(), 16); }

private:
    // Bit-serial GF(2^128) multiplication with the GCM polynomial, no tables.
    void multiply() noexcept {
        std::uint8_t z[16] = {};
        std::uint8_t v[16];
        std::memcpy(v, h_.data(), 16);
        for (std::size_t byte_index = 0; byte_index < 16; ++byte_index) {
            const std::uint8_t byte = acc_[byte_index];
            for (int bit = 7; bit >= 0; --bit) {
                const std::uint8_t mask = static_cast<std::uint8_t>(0u - ((byte >> bit) & 1u));
                for (std::size_t i = 0; i < 16; ++i) {
                    z[i] = static_cast<std::uint8_t>(z[i] ^ (v[i] & mask));
                }
                const std::uint8_t lsb = static_cast<std::uint8_t>(0u - (v[15] & 1u));
                for (std::size_t i = 15; i > 0; --i) {
                    v[i] = static_cast<std::uint8_t>((v[i] >> 1) | (v[i - 1] << 7));
                }
                v[0] = static_cast<std::uint8_t>(v[0] >> 1);
                v[0] = static_cast<std::uint8_t>(v[0] ^ (0xE1u & lsb));
            }
        }
        std::memcpy(acc_.data(), z, 16);
        detail::secure_clear(z, sizeof(z));
        detail::secure_clear(v, sizeof(v));
    }

    std::array<std::uint8_t, kBlockSize> h_{};
    std::array<std::uint8_t, kBlockSize> acc_{};
};

// ---------------------------------------------------------------- GCM core

std::array<std::uint8_t, kBlockSize> gcm_j0(std::span<const std::uint8_t, kGcmNonceSize> nonce) {
    std::array<std::uint8_t, kBlockSize> j0{};
    std::memcpy(j0.data(), nonce.data(), kGcmNonceSize);
    j0[15] = 0x01;
    return j0;
}

void gcm_ctr_crypt(const aes256_round_keys& keys, const std::array<std::uint8_t, kBlockSize>& j0,
                   std::span<const std::uint8_t> input, std::uint8_t* out) noexcept {
    std::array<std::uint8_t, kBlockSize> counter = j0;
    std::array<std::uint8_t, kBlockSize> stream{};
    for (std::size_t offset = 0; offset < input.size(); offset += kBlockSize) {
        increment_be32(counter.data());
        encrypt_block_raw(keys, counter.data(), stream.data());
        const std::size_t chunk = std::min<std::size_t>(kBlockSize, input.size() - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ stream[i]);
        }
    }
    detail::secure_clear(stream.data(), stream.size());
    detail::secure_clear(counter.data(), counter.size());
}

// ---------------------------------------------------------------- CCM core

std::array<std::uint8_t, kBlockSize> ccm_cbc_mac(const aes256_round_keys& keys,
                                                std::span<const std::uint8_t, kCcmNonceSize> nonce,
                                                std::span<const std::uint8_t> aad,
                                                std::span<const std::uint8_t> plaintext, std::size_t tag_len) noexcept {
    std::array<std::uint8_t, kBlockSize> x{};
    std::array<std::uint8_t, kBlockSize> block{};

    // B0: flags || nonce || l(m).
    const std::uint8_t flags =
        static_cast<std::uint8_t>((tag_len - 2) / 2 * 8 | ((aad.empty() ? 0u : 1u) << 6) | (kCcmLengthField - 1));
    block[0] = flags;
    std::memcpy(block.data() + 1, nonce.data(), kCcmNonceSize);
    block[kBlockSize - 3] = static_cast<std::uint8_t>(plaintext.size() >> 16);
    block[kBlockSize - 2] = static_cast<std::uint8_t>(plaintext.size() >> 8);
    block[kBlockSize - 1] = static_cast<std::uint8_t>(plaintext.size());
    xor_block(x.data(), block.data());
    encrypt_block_raw(keys, x.data(), x.data());

    if (!aad.empty()) {
        // SP 800-38C A.2.2: the associated data length uses a 2-byte encoding below
        // 0xFF00, otherwise the 0xFFFE / 0xFFFF escapes with a 4- or 8-byte length.
        std::size_t prefix_len = 2;
        if (aad.size() >= 0xFF00) {
            prefix_len = aad.size() <= 0xFFFFFFFFu ? 6 : 10;
        }
        const std::size_t total = prefix_len + aad.size();
        const std::size_t blocks = (total + kBlockSize - 1) / kBlockSize;
        std::vector<std::uint8_t> buffer(blocks * kBlockSize, 0);
        if (prefix_len == 2) {
            buffer[0] = static_cast<std::uint8_t>(aad.size() >> 8);
            buffer[1] = static_cast<std::uint8_t>(aad.size());
        } else if (prefix_len == 6) {
            buffer[0] = 0xFF;
            buffer[1] = 0xFE;
            detail::store_be32(buffer.data() + 2, static_cast<std::uint32_t>(aad.size()));
        } else {
            buffer[0] = 0xFF;
            buffer[1] = 0xFF;
            detail::store_be64(buffer.data() + 2, static_cast<std::uint64_t>(aad.size()));
        }
        std::memcpy(buffer.data() + prefix_len, aad.data(), aad.size());
        for (std::size_t offset = 0; offset < buffer.size(); offset += kBlockSize) {
            xor_block(x.data(), buffer.data() + offset);
            encrypt_block_raw(keys, x.data(), x.data());
        }
        detail::secure_clear(buffer.data(), buffer.size());
    }

    for (std::size_t offset = 0; offset < plaintext.size(); offset += kBlockSize) {
        const std::size_t chunk = std::min<std::size_t>(kBlockSize, plaintext.size() - offset);
        std::memset(block.data(), 0, kBlockSize);
        std::memcpy(block.data(), plaintext.data() + offset, chunk);
        xor_block(x.data(), block.data());
        encrypt_block_raw(keys, x.data(), x.data());
    }

    detail::secure_clear(block.data(), block.size());
    return x;
}

std::array<std::uint8_t, kBlockSize> ccm_a0(std::span<const std::uint8_t, kCcmNonceSize> nonce) {
    std::array<std::uint8_t, kBlockSize> a0{};
    a0[0] = static_cast<std::uint8_t>(kCcmLengthField - 1);
    std::memcpy(a0.data() + 1, nonce.data(), kCcmNonceSize);
    return a0;
}

void ccm_ctr_crypt(const aes256_round_keys& keys, const std::array<std::uint8_t, kBlockSize>& a0,
                   std::span<const std::uint8_t> input, std::uint8_t* out) {
    std::array<std::uint8_t, kBlockSize> counter = a0;
    std::array<std::uint8_t, kBlockSize> stream{};
    for (std::size_t offset = 0; offset < input.size(); offset += kBlockSize) {
        // Increment the 3-byte counter field at the tail.
        for (std::size_t i = kBlockSize; i-- > kBlockSize - kCcmLengthField;) {
            if (++counter[i] != 0) {
                break;
            }
        }
        encrypt_block_raw(keys, counter.data(), stream.data());
        const std::size_t chunk = std::min<std::size_t>(kBlockSize, input.size() - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ stream[i]);
        }
    }
    detail::secure_clear(stream.data(), stream.size());
    detail::secure_clear(counter.data(), counter.size());
}

}  // namespace

std::vector<std::uint8_t> aes256_gcm_seal(const aes256_key& key, std::span<const std::uint8_t, 12> nonce,
                                          std::span<const std::uint8_t> plaintext,
                                          std::span<const std::uint8_t> aad, std::size_t tag_len) {
    require_tag_length(tag_len, 12, 16, "GCM");
    aes256_round_keys keys;
    detail::expand_key(key, keys);

    std::array<std::uint8_t, kBlockSize> h{};
    std::array<std::uint8_t, kBlockSize> zero{};
    encrypt_block_raw(keys, zero.data(), h.data());

    std::array<std::uint8_t, kBlockSize> j0 = gcm_j0(nonce);

    std::vector<std::uint8_t> out(plaintext.size() + tag_len);
    gcm_ctr_crypt(keys, j0, plaintext, out.data());

    ghash_state mac(h.data());
    mac.absorb_padded(aad);
    mac.absorb_padded(std::span<const std::uint8_t>(out.data(), plaintext.size()));
    mac.absorb_lengths(static_cast<std::uint64_t>(aad.size()) * 8, static_cast<std::uint64_t>(plaintext.size()) * 8);
    std::array<std::uint8_t, kBlockSize> tag{};
    mac.digest(tag.data());
    std::array<std::uint8_t, kBlockSize> ek_j0{};
    encrypt_block_raw(keys, j0.data(), ek_j0.data());
    xor_block(tag.data(), ek_j0.data());
    std::memcpy(out.data() + plaintext.size(), tag.data(), tag_len);

    detail::secure_clear(h.data(), h.size());
    detail::secure_clear(tag.data(), tag.size());
    detail::secure_clear(ek_j0.data(), ek_j0.size());
    return out;
}

std::vector<std::uint8_t> aes256_gcm_open(const aes256_key& key, std::span<const std::uint8_t, 12> nonce,
                                          std::span<const std::uint8_t> in_and_tag,
                                          std::span<const std::uint8_t> aad, std::size_t tag_len) {
    require_tag_length(tag_len, 12, 16, "GCM");
    if (in_and_tag.size() < tag_len) {
        throw std::invalid_argument("GCM input shorter than the tag");
    }
    const std::size_t text_size = in_and_tag.size() - tag_len;
    const std::span<const std::uint8_t> ciphertext = in_and_tag.first(text_size);
    const std::span<const std::uint8_t> tag = in_and_tag.last(tag_len);

    aes256_round_keys keys;
    detail::expand_key(key, keys);

    std::array<std::uint8_t, kBlockSize> h{};
    std::array<std::uint8_t, kBlockSize> zero{};
    encrypt_block_raw(keys, zero.data(), h.data());

    std::array<std::uint8_t, kBlockSize> j0 = gcm_j0(nonce);

    ghash_state mac(h.data());
    mac.absorb_padded(aad);
    mac.absorb_padded(ciphertext);
    mac.absorb_lengths(static_cast<std::uint64_t>(aad.size()) * 8, static_cast<std::uint64_t>(text_size) * 8);
    std::array<std::uint8_t, kBlockSize> expected{};
    mac.digest(expected.data());
    std::array<std::uint8_t, kBlockSize> ek_j0{};
    encrypt_block_raw(keys, j0.data(), ek_j0.data());
    xor_block(expected.data(), ek_j0.data());

    const bool authentic = detail::ct_equal(std::span<const std::uint8_t>(expected).first(tag_len), tag);
    detail::secure_clear(expected.data(), expected.size());
    detail::secure_clear(h.data(), h.size());
    detail::secure_clear(ek_j0.data(), ek_j0.size());
    if (!authentic) {
        throw crypto_error("GCM authentication failed");
    }

    std::vector<std::uint8_t> out(text_size);
    gcm_ctr_crypt(keys, j0, ciphertext, out.data());
    return out;
}

std::vector<std::uint8_t> aes256_ccm_seal(const aes256_key& key, std::span<const std::uint8_t, 12> nonce,
                                          std::span<const std::uint8_t> plaintext,
                                          std::span<const std::uint8_t> aad, std::size_t tag_len) {
    require_ccm_tag_length(tag_len);
    if (plaintext.size() > kCcmLengthMax) {
        throw std::invalid_argument("CCM plaintext exceeds 2^24-1 bytes");
    }
    aes256_round_keys keys;
    detail::expand_key(key, keys);

    std::array<std::uint8_t, kBlockSize> mac = ccm_cbc_mac(keys, nonce, aad, plaintext, tag_len);
    std::array<std::uint8_t, kBlockSize> a0 = ccm_a0(nonce);
    std::array<std::uint8_t, kBlockSize> s0{};
    encrypt_block_raw(keys, a0.data(), s0.data());
    xor_block(mac.data(), s0.data());

    std::vector<std::uint8_t> out(plaintext.size() + tag_len);
    ccm_ctr_crypt(keys, a0, plaintext, out.data());
    std::memcpy(out.data() + plaintext.size(), mac.data(), tag_len);

    detail::secure_clear(mac.data(), mac.size());
    detail::secure_clear(s0.data(), s0.size());
    return out;
}

std::vector<std::uint8_t> aes256_ccm_open(const aes256_key& key, std::span<const std::uint8_t, 12> nonce,
                                          std::span<const std::uint8_t> in_and_tag,
                                          std::span<const std::uint8_t> aad, std::size_t tag_len) {
    require_ccm_tag_length(tag_len);
    if (in_and_tag.size() < tag_len) {
        throw std::invalid_argument("CCM input shorter than the tag");
    }
    const std::size_t text_size = in_and_tag.size() - tag_len;
    if (text_size > kCcmLengthMax) {
        throw std::invalid_argument("CCM ciphertext exceeds 2^24-1 bytes");
    }
    const std::span<const std::uint8_t> ciphertext = in_and_tag.first(text_size);
    const std::span<const std::uint8_t> tag = in_and_tag.last(tag_len);

    aes256_round_keys keys;
    detail::expand_key(key, keys);

    std::vector<std::uint8_t> out(text_size);
    std::array<std::uint8_t, kBlockSize> a0 = ccm_a0(nonce);
    ccm_ctr_crypt(keys, a0, ciphertext, out.data());

    std::array<std::uint8_t, kBlockSize> mac = ccm_cbc_mac(keys, nonce, aad, out, tag_len);
    std::array<std::uint8_t, kBlockSize> s0{};
    encrypt_block_raw(keys, a0.data(), s0.data());
    xor_block(mac.data(), s0.data());

    const bool authentic = detail::ct_equal(std::span<const std::uint8_t>(mac).first(tag_len), tag);
    detail::secure_clear(mac.data(), mac.size());
    detail::secure_clear(s0.data(), s0.size());
    if (!authentic) {
        detail::secure_clear(out.data(), out.size());
        throw crypto_error("CCM authentication failed");
    }
    return out;
}

}  // namespace crypto_static_lib



