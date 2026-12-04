#include <crypto_static_lib/kdf.h>

#include <array>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <crypto_static_lib/mac.h>
#include <crypto_static_lib/sha2.h>

#include "blake2b.h"
#include "byte_order.h"
#include "secure_clear.h"

namespace crypto_static_lib {
namespace {



std::vector<std::uint8_t> hkdf_extract_sha256(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm) {
    std::vector<std::uint8_t> zero_salt;
    std::span<const std::uint8_t> effective = salt;
    if (salt.empty()) {
        zero_salt.assign(32, 0);
        effective = zero_salt;
    }
    const hmac_sha256_tag prk = hmac_sha256(effective, ikm);
    return std::vector<std::uint8_t>(prk.begin(), prk.end());
}

std::vector<std::uint8_t> hkdf_extract_sha384(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm) {
    std::vector<std::uint8_t> zero_salt;
    std::span<const std::uint8_t> effective = salt;
    if (salt.empty()) {
        zero_salt.assign(48, 0);
        effective = zero_salt;
    }
    const hmac_sha384_tag prk = hmac_sha384(effective, ikm);
    return std::vector<std::uint8_t>(prk.begin(), prk.end());
}

std::vector<std::uint8_t> hkdf_extract_sha512(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm) {
    std::vector<std::uint8_t> zero_salt;
    std::span<const std::uint8_t> effective = salt;
    if (salt.empty()) {
        zero_salt.assign(64, 0);
        effective = zero_salt;
    }
    const hmac_sha512_tag prk = hmac_sha512(effective, ikm);
    return std::vector<std::uint8_t>(prk.begin(), prk.end());
}

template <std::size_t HashLen, typename MacFn>
std::vector<std::uint8_t> hkdf_expand(std::span<const std::uint8_t> prk, std::span<const std::uint8_t> info,
                                      std::size_t length, MacFn mac) {
    std::vector<std::uint8_t> okm;
    okm.reserve(length);
    std::vector<std::uint8_t> previous;
    for (std::size_t counter = 1; okm.size() < length; ++counter) {
        std::vector<std::uint8_t> input = previous;
        input.insert(input.end(), info.begin(), info.end());
        input.push_back(static_cast<std::uint8_t>(counter));
        std::vector<std::uint8_t> block = mac(prk, input);
        const std::size_t need = std::min<std::size_t>(block.size(), length - okm.size());
        okm.insert(okm.end(), block.begin(), block.begin() + static_cast<std::ptrdiff_t>(need));
        detail::secure_clear(previous.data(), previous.size());
        previous.assign(block.begin(), block.end());
        detail::secure_clear(block.data(), block.size());
        detail::secure_clear(input.data(), input.size());
    }
    detail::secure_clear(previous.data(), previous.size());
    return okm;
}

template <typename Extract>
std::vector<std::uint8_t> hkdf_dispatch(std::span<const std::uint8_t> ikm, std::span<const std::uint8_t> salt,
                                        std::span<const std::uint8_t> info, std::size_t length,
                                        std::size_t hashlen, Extract extract, auto mac) {
    constexpr std::size_t kMax = 255;
    if (length < 1 || length > kMax * hashlen) {
        throw std::invalid_argument("HKDF length must be in [1, 255 * hashlen]");
    }
    const std::vector<std::uint8_t> prk = extract(salt, ikm);
    std::vector<std::uint8_t> okm = hkdf_expand<0>(prk, info, length, mac);
    detail::secure_clear(const_cast<std::uint8_t*>(prk.data()), prk.size());
    return okm;
}

template <typename MacFn>
std::vector<std::uint8_t> pbkdf2(std::span<const std::uint8_t> password, std::span<const std::uint8_t> salt,
                                 std::uint32_t iterations, std::size_t length, std::size_t hashlen, MacFn mac) {
    if (iterations < 1 || length < 1) {
        throw std::invalid_argument("PBKDF2 requires iterations >= 1 and length >= 1");
    }
    std::vector<std::uint8_t> out;
    out.reserve(length);
    for (std::uint32_t block_index = 1; out.size() < length; ++block_index) {
        std::vector<std::uint8_t> input(salt.begin(), salt.end());
        input.push_back(static_cast<std::uint8_t>(block_index >> 24));
        input.push_back(static_cast<std::uint8_t>(block_index >> 16));
        input.push_back(static_cast<std::uint8_t>(block_index >> 8));
        input.push_back(static_cast<std::uint8_t>(block_index));

        std::vector<std::uint8_t> u = mac(password, input);
        std::vector<std::uint8_t> t = u;
        for (std::uint32_t round = 1; round < iterations; ++round) {
            std::vector<std::uint8_t> next = mac(password, std::span<const std::uint8_t>(u.data(), u.size()));
            detail::secure_clear(u.data(), u.size());
            u = std::move(next);
            for (std::size_t i = 0; i < t.size(); ++i) {
                t[i] ^= u[i];
            }
        }
        const std::size_t need = std::min<std::size_t>(hashlen, length - out.size());
        out.insert(out.end(), t.begin(), t.begin() + static_cast<std::ptrdiff_t>(need));
        detail::secure_clear(u.data(), u.size());
        detail::secure_clear(t.data(), t.size());
    }
    return out;
}

}  // namespace

std::vector<std::uint8_t> hkdf_sha256(std::span<const std::uint8_t> ikm, std::span<const std::uint8_t> salt,
                                     std::span<const std::uint8_t> info, std::size_t length) {
    return hkdf_dispatch(ikm, salt, info, length, 32, hkdf_extract_sha256,
                         [](std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
                             const hmac_sha256_tag tag = hmac_sha256(key, data);
                             return std::vector<std::uint8_t>(tag.begin(), tag.end());
                         });
}

std::vector<std::uint8_t> hkdf_sha384(std::span<const std::uint8_t> ikm, std::span<const std::uint8_t> salt,
                                     std::span<const std::uint8_t> info, std::size_t length) {
    return hkdf_dispatch(ikm, salt, info, length, 48, hkdf_extract_sha384,
                         [](std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
                             const hmac_sha384_tag tag = hmac_sha384(key, data);
                             return std::vector<std::uint8_t>(tag.begin(), tag.end());
                         });
}

std::vector<std::uint8_t> hkdf_sha512(std::span<const std::uint8_t> ikm, std::span<const std::uint8_t> salt,
                                     std::span<const std::uint8_t> info, std::size_t length) {
    return hkdf_dispatch(ikm, salt, info, length, 64, hkdf_extract_sha512,
                         [](std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
                             const hmac_sha512_tag tag = hmac_sha512(key, data);
                             return std::vector<std::uint8_t>(tag.begin(), tag.end());
                         });
}

std::vector<std::uint8_t> pbkdf2_hmac_sha256(std::span<const std::uint8_t> password,
                                             std::span<const std::uint8_t> salt, std::uint32_t iterations,
                                             std::size_t length) {
    return pbkdf2(password, salt, iterations, length, 32,
                  [](std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
                      const hmac_sha256_tag tag = hmac_sha256(key, data);
                      return std::vector<std::uint8_t>(tag.begin(), tag.end());
                  });
}

std::vector<std::uint8_t> pbkdf2_hmac_sha384(std::span<const std::uint8_t> password,
                                             std::span<const std::uint8_t> salt, std::uint32_t iterations,
                                             std::size_t length) {
    return pbkdf2(password, salt, iterations, length, 48,
                  [](std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
                      const hmac_sha384_tag tag = hmac_sha384(key, data);
                      return std::vector<std::uint8_t>(tag.begin(), tag.end());
                  });
}

std::vector<std::uint8_t> pbkdf2_hmac_sha512(std::span<const std::uint8_t> password,
                                             std::span<const std::uint8_t> salt, std::uint32_t iterations,
                                             std::size_t length) {
    return pbkdf2(password, salt, iterations, length, 64,
                  [](std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
                      const hmac_sha512_tag tag = hmac_sha512(key, data);
                      return std::vector<std::uint8_t>(tag.begin(), tag.end());
                  });
}

std::vector<std::uint8_t> derive_key(std::string_view context, std::span<const std::uint8_t> ikm,
                                     std::size_t length) {
    if (context.size() > 255) {
        throw std::invalid_argument("derive_key context must be at most 255 bytes");
    }
    if (length < 1 || length > 8160) {
        throw std::invalid_argument("derive_key length must be in [1, 8160]");
    }
    static constexpr std::string_view kLabel = "CryptoStaticLib/DeriveKey/v1";
    std::vector<std::uint8_t> info(kLabel.begin(), kLabel.end());
    info.push_back(0x00);
    info.insert(info.end(), context.begin(), context.end());
    return hkdf_sha256(ikm, {}, info, length);
}

namespace {

// ---------------------------------------------------------------- Argon2id

struct argon2_block {
    std::array<std::uint64_t, 128> v{};
};

inline std::uint64_t blamka(std::uint64_t x, std::uint64_t y) noexcept {
    return x + y + 2ULL * static_cast<std::uint64_t>(static_cast<std::uint32_t>(x)) *
                            static_cast<std::uint64_t>(static_cast<std::uint32_t>(y));
}

inline std::uint64_t arg_rotr(std::uint64_t v, int shift) noexcept {
    return (v >> shift) | (v << (64 - shift));
}

void blamka_g(std::uint64_t& a, std::uint64_t& b, std::uint64_t& c, std::uint64_t& d) noexcept {
    a = blamka(a, b);
    d = arg_rotr(d ^ a, 32);
    c = blamka(c, d);
    b = arg_rotr(b ^ c, 24);
    a = blamka(a, b);
    d = arg_rotr(d ^ a, 16);
    c = blamka(c, d);
    b = arg_rotr(b ^ c, 63);
}

void blamka_round(std::uint64_t* v) noexcept {
    blamka_g(v[0], v[4], v[8], v[12]);
    blamka_g(v[1], v[5], v[9], v[13]);
    blamka_g(v[2], v[6], v[10], v[14]);
    blamka_g(v[3], v[7], v[11], v[15]);
    blamka_g(v[0], v[5], v[10], v[15]);
    blamka_g(v[1], v[6], v[11], v[12]);
    blamka_g(v[2], v[7], v[8], v[13]);
    blamka_g(v[3], v[4], v[9], v[14]);
}

/// Argon2 compression G: next = tmp ^ P(blockR) where tmp = blockR (optionally xor old next).
void fill_block(const argon2_block& prev, const argon2_block& ref, argon2_block& next, bool with_xor) noexcept {
    argon2_block block_r;
    for (int i = 0; i < 128; ++i) {
        block_r.v[i] = ref.v[i] ^ prev.v[i];
    }
    argon2_block block_tmp = block_r;
    if (with_xor) {
        for (int i = 0; i < 128; ++i) {
            block_tmp.v[i] ^= next.v[i];
        }
    }
    for (int i = 0; i < 8; ++i) {
        blamka_round(&block_r.v[16 * i]);
    }
    for (int i = 0; i < 8; ++i) {
        std::uint64_t column[16];
        for (int j = 0; j < 8; ++j) {
            column[2 * j] = block_r.v[16 * j + 2 * i];
            column[2 * j + 1] = block_r.v[16 * j + 2 * i + 1];
        }
        blamka_round(column);
        for (int j = 0; j < 8; ++j) {
            block_r.v[16 * j + 2 * i] = column[2 * j];
            block_r.v[16 * j + 2 * i + 1] = column[2 * j + 1];
        }
        detail::secure_clear(column, sizeof(column));
    }
    for (int i = 0; i < 128; ++i) {
        next.v[i] = block_tmp.v[i] ^ block_r.v[i];
    }
    detail::secure_clear(block_r.v.data(), sizeof(block_r.v));
    detail::secure_clear(block_tmp.v.data(), sizeof(block_tmp.v));
}

void next_addresses(argon2_block& address, argon2_block& input, const argon2_block& zero) noexcept {
    ++input.v[6];
    fill_block(zero, input, address, false);
    fill_block(zero, address, address, false);
}

std::uint32_t index_alpha(std::uint32_t pass, std::uint32_t slice, std::uint32_t index, std::uint32_t lane_length,
                          std::uint32_t segment_length, std::uint32_t pseudo_rand, bool same_lane) noexcept {
    std::uint32_t reference_area_size;
    if (pass == 0) {
        if (slice == 0) {
            reference_area_size = index - 1;
        } else if (same_lane) {
            reference_area_size = slice * segment_length + index - 1;
        } else {
            reference_area_size = slice * segment_length + (index == 0 ? static_cast<std::uint32_t>(-1) : 0);
        }
    } else {
        if (same_lane) {
            reference_area_size = lane_length - segment_length + index - 1;
        } else {
            reference_area_size = lane_length - segment_length + (index == 0 ? static_cast<std::uint32_t>(-1) : 0);
        }
    }

    std::uint64_t relative = pseudo_rand;
    relative = (relative * relative) >> 32;
    relative = reference_area_size - 1 - ((static_cast<std::uint64_t>(reference_area_size) * relative) >> 32);

    std::uint32_t start = 0;
    if (pass != 0) {
        start = (slice == 3) ? 0 : (slice + 1) * segment_length;
    }
    return static_cast<std::uint32_t>((start + relative) % lane_length);
}

void store_le64_words(std::uint8_t* out, std::uint64_t value) noexcept { detail::store_le64(out, value); }

}  // namespace

std::vector<std::uint8_t> argon2id(std::span<const std::uint8_t> password, std::span<const std::uint8_t> salt,
                                   std::uint32_t m_cost_kib, std::uint32_t t_cost, std::uint32_t lanes,
                                   std::size_t length, std::span<const std::uint8_t> secret,
                                   std::span<const std::uint8_t> ad) {
    static_assert(sizeof(std::size_t) >= 4);
    if (salt.size() < 8) {
        throw std::invalid_argument("argon2id salt must be at least 8 bytes");
    }
    if (lanes < 1 || lanes > 0xFFFFFF) {
        throw std::invalid_argument("argon2id lanes out of range");
    }
    if (m_cost_kib < 8 * lanes) {
        throw std::invalid_argument("argon2id m_cost must be at least 8 * lanes KiB");
    }
    if (t_cost < 1) {
        throw std::invalid_argument("argon2id t_cost must be at least 1");
    }
    if (length < 4) {
        throw std::invalid_argument("argon2id output length must be at least 4");
    }
    if (secret.size() > 0xFFFFFFFFu || ad.size() > 0xFFFFFFFFu) {
        throw std::invalid_argument("argon2id secret/ad too large");
    }
    if (password.size() > 0xFFFFFFFFu) {
        throw std::invalid_argument("argon2id password too large");
    }

    constexpr std::uint32_t kVersion = 0x13;
    constexpr std::uint32_t kType = 2;  // Argon2id

    // H0 absorbs every parameter and input.
    std::vector<std::uint8_t> h0_input;
    auto append_le32 = [&h0_input](std::uint32_t value) {
        std::array<std::uint8_t, 4> buf{};
        detail::store_le32(buf.data(), value);
        h0_input.insert(h0_input.end(), buf.begin(), buf.end());
    };
    append_le32(lanes);
    append_le32(static_cast<std::uint32_t>(length));
    append_le32(m_cost_kib);
    append_le32(t_cost);
    append_le32(kVersion);
    append_le32(kType);
    append_le32(static_cast<std::uint32_t>(password.size()));
    h0_input.insert(h0_input.end(), password.begin(), password.end());
    append_le32(static_cast<std::uint32_t>(salt.size()));
    h0_input.insert(h0_input.end(), salt.begin(), salt.end());
    append_le32(static_cast<std::uint32_t>(secret.size()));
    h0_input.insert(h0_input.end(), secret.begin(), secret.end());
    append_le32(static_cast<std::uint32_t>(ad.size()));
    h0_input.insert(h0_input.end(), ad.begin(), ad.end());

    std::array<std::uint8_t, 64> h0{};
    detail::blake2b_512(h0_input.data(), h0_input.size(), nullptr, 0, h0.data());
    detail::secure_clear(h0_input.data(), h0_input.size());

    // Memory geometry: m' = 4 * lanes * floor(m / (4 * lanes)).
    const std::uint32_t segment_length = m_cost_kib / (4 * lanes);
    const std::uint32_t lane_length = segment_length * 4;
    const std::uint32_t total_blocks = lane_length * lanes;

    std::vector<argon2_block> memory(total_blocks);
    auto wipe = [&memory]() noexcept {
        for (argon2_block& block : memory) {
            detail::secure_clear(block.v.data(), sizeof(block.v));
        }
    };

    // Initial two blocks per lane via H'.
    for (std::uint32_t lane = 0; lane < lanes; ++lane) {
        for (std::uint32_t column = 0; column < 2; ++column) {
            std::array<std::uint8_t, 72> seed{};
            std::memcpy(seed.data(), h0.data(), h0.size());
            detail::store_le32(seed.data() + 64, column);
            detail::store_le32(seed.data() + 68, lane);
            std::array<std::uint8_t, 1024> block_bytes{};
            detail::argon2_h_prime(seed.data(), seed.size(), block_bytes.data(), block_bytes.size());
            for (int i = 0; i < 128; ++i) {
                memory[lane * lane_length + column].v[i] = detail::load_le64(block_bytes.data() + 8 * i);
            }
            detail::secure_clear(block_bytes.data(), block_bytes.size());
            detail::secure_clear(seed.data(), seed.size());
        }
    }

    for (std::uint32_t pass = 0; pass < t_cost; ++pass) {
        for (std::uint32_t slice = 0; slice < 4; ++slice) {
            for (std::uint32_t lane = 0; lane < lanes; ++lane) {
                const bool data_independent = pass == 0 && slice < 2;

                argon2_block zero{};
                argon2_block input{};
                argon2_block address{};
                if (data_independent) {
                    input.v[0] = pass;
                    input.v[1] = lane;
                    input.v[2] = slice;
                    input.v[3] = total_blocks;
                    input.v[4] = t_cost;
                    input.v[5] = kType;
                }

                std::uint32_t start_index = 0;
                if (pass == 0 && slice == 0) {
                    start_index = 2;
                    if (data_independent) {
                        next_addresses(address, input, zero);
                    }
                }

                std::uint64_t curr_offset =
                    static_cast<std::uint64_t>(lane) * lane_length + slice * segment_length + start_index;
                std::uint64_t prev_offset =
                    (curr_offset % lane_length == 0) ? curr_offset + lane_length - 1 : curr_offset - 1;

                for (std::uint32_t i = start_index; i < segment_length; ++i, ++curr_offset, ++prev_offset) {
                    if (curr_offset % lane_length == 1) {
                        prev_offset = curr_offset - 1;
                    }
                    std::uint64_t pseudo_rand;
                    if (data_independent) {
                        if (i % 128 == 0) {
                            next_addresses(address, input, zero);
                        }
                        pseudo_rand = address.v[i % 128];
                    } else {
                        pseudo_rand = memory[prev_offset].v[0];
                    }
                    std::uint32_t ref_lane = static_cast<std::uint32_t>((pseudo_rand >> 32) % lanes);
                    if (pass == 0 && slice == 0) {
                        ref_lane = lane;
                    }
                    const std::uint32_t ref_index = index_alpha(pass, slice, i, lane_length, segment_length,
                                                                static_cast<std::uint32_t>(pseudo_rand & 0xFFFFFFFFu),
                                                                ref_lane == lane);
                    const std::uint64_t ref_offset = static_cast<std::uint64_t>(ref_lane) * lane_length + ref_index;
                    fill_block(memory[prev_offset], memory[ref_offset], memory[curr_offset], pass != 0);
                }
                detail::secure_clear(zero.v.data(), sizeof(zero.v));
                detail::secure_clear(input.v.data(), sizeof(input.v));
                detail::secure_clear(address.v.data(), sizeof(address.v));
            }
        }
    }

    argon2_block final_block = memory[lane_length - 1];
    for (std::uint32_t lane = 1; lane < lanes; ++lane) {
        for (int i = 0; i < 128; ++i) {
            final_block.v[i] ^= memory[static_cast<std::uint64_t>(lane) * lane_length + lane_length - 1].v[i];
        }
    }

    std::array<std::uint8_t, 1024> final_bytes{};
    for (int i = 0; i < 128; ++i) {
        detail::store_le64(final_bytes.data() + 8 * i, final_block.v[i]);
    }
    std::vector<std::uint8_t> tag(length);
    detail::argon2_h_prime(final_bytes.data(), final_bytes.size(), tag.data(), length);
    detail::secure_clear(final_bytes.data(), final_bytes.size());
    detail::secure_clear(final_block.v.data(), sizeof(final_block.v));
    detail::secure_clear(h0.data(), h0.size());
    wipe();
    return tag;
}

}  // namespace crypto_static_lib

