#include <crypto_static_lib/aes.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "aes_internal.h"
#include "ct_compare.h"
#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

using detail::aes256_round_keys;
using detail::decrypt_block_raw;
using detail::encrypt_block_raw;

constexpr std::size_t kBlockSize = 16;

void require_block_aligned(std::size_t size, const char* what) {
    if (size % kBlockSize != 0) {
        throw std::invalid_argument(std::string(what) + " must be a multiple of 16 bytes");
    }
}

void increment_counter_be(std::array<std::uint8_t, kBlockSize>& counter) noexcept {
    for (std::size_t i = kBlockSize; i-- > 0;) {
        if (++counter[i] != 0) {
            return;
        }
    }
}

std::uint8_t xtime(std::uint8_t v) noexcept {
    return static_cast<std::uint8_t>((v << 1) ^ ((v >> 7) * 0x1Bu));
}

// Multiply the little-endian 128-bit tweak by alpha in GF(2^128).
void xts_mul_alpha(std::array<std::uint8_t, kBlockSize>& tweak) noexcept {
    std::uint8_t carry = 0;
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        const std::uint8_t next = static_cast<std::uint8_t>(tweak[i] >> 7);
        tweak[i] = static_cast<std::uint8_t>((tweak[i] << 1) | carry);
        carry = next;
    }
    if (carry != 0) {
        tweak[0] ^= 0x87;
    }
}

void xor_into(std::uint8_t* dst, const std::uint8_t* src) noexcept {
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        dst[i] ^= src[i];
    }
}

std::size_t pkcs7_pad_length(std::size_t size) noexcept {
    return kBlockSize - (size % kBlockSize);
}

// Constant-time PKCS#7 validation over the decrypted buffer.
std::size_t validate_pkcs7(std::span<const std::uint8_t> plaintext) {
    const std::uint8_t pad = plaintext.back();
    std::uint8_t invalid = static_cast<std::uint8_t>(pad == 0 || pad > kBlockSize);
    const std::size_t span = std::min<std::size_t>(pad == 0 ? 1 : pad, kBlockSize);
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        const std::uint8_t in_span = static_cast<std::uint8_t>(i < span);
        const std::uint8_t mask = static_cast<std::uint8_t>(0u - in_span);
        const std::uint8_t candidate = plaintext[plaintext.size() - 1 - i];
        invalid = static_cast<std::uint8_t>(invalid | (mask & (candidate ^ pad)));
    }
    if (invalid != 0) {
        throw crypto_error("CBC padding is invalid");
    }
    return pad;
}

}  // namespace

std::vector<std::uint8_t> aes256_ecb_encrypt(const aes256_key& key, std::span<const std::uint8_t> plaintext) {
    require_block_aligned(plaintext.size(), "ECB plaintext");
    aes256_round_keys keys;
    detail::expand_key(key, keys);
    std::vector<std::uint8_t> out(plaintext.size());
    for (std::size_t offset = 0; offset < plaintext.size(); offset += kBlockSize) {
        encrypt_block_raw(keys, plaintext.data() + offset, out.data() + offset);
    }
    return out;
}

std::vector<std::uint8_t> aes256_ecb_decrypt(const aes256_key& key, std::span<const std::uint8_t> ciphertext) {
    require_block_aligned(ciphertext.size(), "ECB ciphertext");
    aes256_round_keys keys;
    detail::expand_key(key, keys);
    std::vector<std::uint8_t> out(ciphertext.size());
    for (std::size_t offset = 0; offset < ciphertext.size(); offset += kBlockSize) {
        decrypt_block_raw(keys, ciphertext.data() + offset, out.data() + offset);
    }
    return out;
}

std::vector<std::uint8_t> aes256_cbc_encrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                             std::span<const std::uint8_t> plaintext) {
    aes256_round_keys keys;
    detail::expand_key(key, keys);
    const std::size_t pad = pkcs7_pad_length(plaintext.size());
    std::vector<std::uint8_t> buffer(plaintext.size() + pad);
    std::copy(plaintext.begin(), plaintext.end(), buffer.begin());
    std::fill(buffer.begin() + static_cast<std::ptrdiff_t>(plaintext.size()), buffer.end(),
              static_cast<std::uint8_t>(pad));

    std::array<std::uint8_t, kBlockSize> chain;
    std::memcpy(chain.data(), iv.data(), kBlockSize);
    for (std::size_t offset = 0; offset < buffer.size(); offset += kBlockSize) {
        xor_into(buffer.data() + offset, chain.data());
        encrypt_block_raw(keys, buffer.data() + offset, buffer.data() + offset);
        std::memcpy(chain.data(), buffer.data() + offset, kBlockSize);
    }
    detail::secure_clear(chain.data(), chain.size());
    return buffer;
}

std::vector<std::uint8_t> aes256_cbc_decrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                             std::span<const std::uint8_t> ciphertext) {
    if (ciphertext.empty() || ciphertext.size() % kBlockSize != 0) {
        throw std::invalid_argument("CBC ciphertext must be a non-empty multiple of 16 bytes");
    }
    aes256_round_keys keys;
    detail::expand_key(key, keys);
    std::vector<std::uint8_t> buffer(ciphertext.begin(), ciphertext.end());
    std::array<std::uint8_t, kBlockSize> chain;
    std::memcpy(chain.data(), iv.data(), kBlockSize);
    for (std::size_t offset = 0; offset < buffer.size(); offset += kBlockSize) {
        std::array<std::uint8_t, kBlockSize> saved;
        std::memcpy(saved.data(), buffer.data() + offset, kBlockSize);
        decrypt_block_raw(keys, buffer.data() + offset, buffer.data() + offset);
        xor_into(buffer.data() + offset, chain.data());
        std::memcpy(chain.data(), saved.data(), kBlockSize);
        detail::secure_clear(saved.data(), saved.size());
    }
    detail::secure_clear(chain.data(), chain.size());
    const std::size_t pad = validate_pkcs7(buffer);
    buffer.resize(buffer.size() - pad);
    return buffer;
}

std::vector<std::uint8_t> aes256_ctr_xcrypt(const aes256_key& key, std::span<const std::uint8_t, 16> counter,
                                            std::span<const std::uint8_t> input) {
    if (input.empty()) {
        return {};
    }
    const std::size_t blocks = (input.size() + kBlockSize - 1) / kBlockSize;
    std::array<std::uint8_t, kBlockSize> last;
    std::memcpy(last.data(), counter.data(), kBlockSize);
    bool wrapped = false;
    for (std::size_t i = 1; i < blocks && !wrapped; ++i) {
        bool carry = true;
        for (std::size_t j = kBlockSize; j-- > 0;) {
            if (++last[j] != 0) {
                carry = false;
                break;
            }
        }
        wrapped = carry;
    }
    if (wrapped) {
        throw std::invalid_argument("CTR counter range exceeds 2^128-1");
    }
    std::array<std::uint8_t, kBlockSize> current;
    std::memcpy(current.data(), counter.data(), kBlockSize);

    aes256_round_keys keys;
    detail::expand_key(key, keys);
    std::vector<std::uint8_t> out(input.size());
    std::array<std::uint8_t, kBlockSize> stream;
    for (std::size_t offset = 0; offset < input.size(); offset += kBlockSize) {
        encrypt_block_raw(keys, current.data(), stream.data());
        const std::size_t chunk = std::min<std::size_t>(kBlockSize, input.size() - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ stream[i]);
        }
        if (offset + kBlockSize < input.size()) {
            increment_counter_be(current);
        }
    }
    detail::secure_clear(stream.data(), stream.size());
    detail::secure_clear(current.data(), current.size());
    return out;
}

std::vector<std::uint8_t> aes256_ofb_xcrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                            std::span<const std::uint8_t> input) {
    if (input.empty()) {
        return {};
    }
    aes256_round_keys keys;
    detail::expand_key(key, keys);
    std::array<std::uint8_t, kBlockSize> feedback;
    std::memcpy(feedback.data(), iv.data(), kBlockSize);
    std::vector<std::uint8_t> out(input.size());
    for (std::size_t offset = 0; offset < input.size(); offset += kBlockSize) {
        encrypt_block_raw(keys, feedback.data(), feedback.data());
        const std::size_t chunk = std::min<std::size_t>(kBlockSize, input.size() - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ feedback[i]);
        }
    }
    detail::secure_clear(feedback.data(), feedback.size());
    return out;
}

namespace {

std::vector<std::uint8_t> cfb_xcrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                     std::span<const std::uint8_t> input, unsigned segment_bits, bool encrypt) {
    if (segment_bits != 8 && segment_bits != 128) {
        throw std::invalid_argument("CFB segment size must be 8 or 128 bits");
    }
    if (input.empty()) {
        return {};
    }
    aes256_round_keys keys;
    detail::expand_key(key, keys);
    const std::size_t segment = segment_bits / 8;
    std::array<std::uint8_t, kBlockSize> reg;
    std::memcpy(reg.data(), iv.data(), kBlockSize);
    std::array<std::uint8_t, kBlockSize> keystream;
    std::vector<std::uint8_t> out(input.size());
    for (std::size_t offset = 0; offset < input.size(); offset += segment) {
        encrypt_block_raw(keys, reg.data(), keystream.data());
        const std::size_t chunk = std::min<std::size_t>(segment, input.size() - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ keystream[i]);
        }
        const std::uint8_t* feedback = encrypt ? out.data() + offset : input.data() + offset;
        // Shift the register by the bytes actually consumed. A final partial segment
        // must not read a full block, or it would run past the buffers.
        const std::size_t keep = kBlockSize - chunk;
        std::memmove(reg.data(), reg.data() + chunk, keep);
        std::memcpy(reg.data() + keep, feedback, chunk);
    }
    detail::secure_clear(keystream.data(), keystream.size());
    detail::secure_clear(reg.data(), reg.size());
    return out;
}

}  // namespace

std::vector<std::uint8_t> aes256_cfb_encrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                             std::span<const std::uint8_t> plaintext, unsigned segment_bits) {
    return cfb_xcrypt(key, iv, plaintext, segment_bits, true);
}

std::vector<std::uint8_t> aes256_cfb_decrypt(const aes256_key& key, std::span<const std::uint8_t, 16> iv,
                                             std::span<const std::uint8_t> ciphertext, unsigned segment_bits) {
    return cfb_xcrypt(key, iv, ciphertext, segment_bits, false);
}

std::vector<std::uint8_t> aes256_xts_encrypt(const aes256_key& data_key, const aes256_key& tweak_key,
                                             std::span<const std::uint8_t, 16> tweak,
                                             std::span<const std::uint8_t> plaintext) {
    if (plaintext.size() < kBlockSize) {
        throw std::invalid_argument("XTS plaintext must be at least one block");
    }
    if (detail::ct_equal(data_key, tweak_key)) {
        throw std::invalid_argument("XTS data key and tweak key must differ");
    }
    aes256_round_keys data_keys;
    aes256_round_keys tweak_keys;
    detail::expand_key(data_key, data_keys);
    detail::expand_key(tweak_key, tweak_keys);

    std::array<std::uint8_t, kBlockSize> t;
    encrypt_block_raw(tweak_keys, tweak.data(), t.data());

    const std::size_t full = plaintext.size() / kBlockSize;
    const std::size_t tail = plaintext.size() % kBlockSize;
    std::vector<std::uint8_t> out(plaintext.size());
    std::array<std::uint8_t, kBlockSize> buffer;

    if (tail == 0) {
        for (std::size_t index = 0; index < full; ++index) {
            std::memcpy(buffer.data(), plaintext.data() + index * kBlockSize, kBlockSize);
            xor_into(buffer.data(), t.data());
            encrypt_block_raw(data_keys, buffer.data(), buffer.data());
            xor_into(buffer.data(), t.data());
            std::memcpy(out.data() + index * kBlockSize, buffer.data(), kBlockSize);
            xts_mul_alpha(t);
        }
    } else {
        for (std::size_t index = 0; index + 1 < full; ++index) {
            std::memcpy(buffer.data(), plaintext.data() + index * kBlockSize, kBlockSize);
            xor_into(buffer.data(), t.data());
            encrypt_block_raw(data_keys, buffer.data(), buffer.data());
            xor_into(buffer.data(), t.data());
            std::memcpy(out.data() + index * kBlockSize, buffer.data(), kBlockSize);
            xts_mul_alpha(t);
        }
        const std::size_t start = (full - 1) * kBlockSize;
        std::array<std::uint8_t, kBlockSize> cc;
        std::memcpy(buffer.data(), plaintext.data() + start, kBlockSize);
        xor_into(buffer.data(), t.data());
        encrypt_block_raw(data_keys, buffer.data(), cc.data());
        xor_into(cc.data(), t.data());

        std::array<std::uint8_t, kBlockSize> last;
        std::memcpy(last.data(), plaintext.data() + start + kBlockSize, tail);
        std::memcpy(last.data() + tail, cc.data() + tail, kBlockSize - tail);
        xts_mul_alpha(t);
        xor_into(last.data(), t.data());
        encrypt_block_raw(data_keys, last.data(), last.data());
        xor_into(last.data(), t.data());

        std::memcpy(out.data() + start, last.data(), kBlockSize);
        std::memcpy(out.data() + start + kBlockSize, cc.data(), tail);
        detail::secure_clear(cc.data(), cc.size());
        detail::secure_clear(last.data(), last.size());
    }
    detail::secure_clear(buffer.data(), buffer.size());
    detail::secure_clear(t.data(), t.size());
    return out;
}

std::vector<std::uint8_t> aes256_xts_decrypt(const aes256_key& data_key, const aes256_key& tweak_key,
                                             std::span<const std::uint8_t, 16> tweak,
                                             std::span<const std::uint8_t> ciphertext) {
    if (ciphertext.size() < kBlockSize) {
        throw std::invalid_argument("XTS ciphertext must be at least one block");
    }
    if (detail::ct_equal(data_key, tweak_key)) {
        throw std::invalid_argument("XTS data key and tweak key must differ");
    }
    aes256_round_keys data_keys;
    aes256_round_keys tweak_keys;
    detail::expand_key(data_key, data_keys);
    detail::expand_key(tweak_key, tweak_keys);

    std::array<std::uint8_t, kBlockSize> t;
    encrypt_block_raw(tweak_keys, tweak.data(), t.data());

    const std::size_t full = ciphertext.size() / kBlockSize;
    const std::size_t tail = ciphertext.size() % kBlockSize;
    std::vector<std::uint8_t> out(ciphertext.size());
    std::array<std::uint8_t, kBlockSize> buffer;

    if (tail == 0) {
        for (std::size_t index = 0; index < full; ++index) {
            std::memcpy(buffer.data(), ciphertext.data() + index * kBlockSize, kBlockSize);
            xor_into(buffer.data(), t.data());
            decrypt_block_raw(data_keys, buffer.data(), buffer.data());
            xor_into(buffer.data(), t.data());
            std::memcpy(out.data() + index * kBlockSize, buffer.data(), kBlockSize);
            xts_mul_alpha(t);
        }
    } else {
        for (std::size_t index = 0; index + 1 < full; ++index) {
            std::memcpy(buffer.data(), ciphertext.data() + index * kBlockSize, kBlockSize);
            xor_into(buffer.data(), t.data());
            decrypt_block_raw(data_keys, buffer.data(), buffer.data());
            xor_into(buffer.data(), t.data());
            std::memcpy(out.data() + index * kBlockSize, buffer.data(), kBlockSize);
            xts_mul_alpha(t);
        }
        const std::size_t start = (full - 1) * kBlockSize;
        const std::array<std::uint8_t, kBlockSize> t_prev = t;
        std::array<std::uint8_t, kBlockSize> pp;
        std::memcpy(buffer.data(), ciphertext.data() + start, kBlockSize);
        xts_mul_alpha(t);
        xor_into(buffer.data(), t.data());
        decrypt_block_raw(data_keys, buffer.data(), pp.data());
        xor_into(pp.data(), t.data());

        std::array<std::uint8_t, kBlockSize> cc;
        std::memcpy(cc.data(), ciphertext.data() + start + kBlockSize, tail);
        std::memcpy(cc.data() + tail, pp.data() + tail, kBlockSize - tail);
        xor_into(cc.data(), t_prev.data());
        decrypt_block_raw(data_keys, cc.data(), cc.data());
        xor_into(cc.data(), t_prev.data());

        std::memcpy(out.data() + start, cc.data(), kBlockSize);
        std::memcpy(out.data() + start + kBlockSize, pp.data(), tail);
        detail::secure_clear(cc.data(), cc.size());
        detail::secure_clear(pp.data(), pp.size());
    }
    detail::secure_clear(buffer.data(), buffer.size());
    detail::secure_clear(t.data(), t.size());
    return out;
}

}  // namespace crypto_static_lib



