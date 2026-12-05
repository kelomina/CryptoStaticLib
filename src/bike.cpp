#include <crypto_static_lib/bike.h>

#include <crypto_static_lib/sha3.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace crypto_static_lib {
namespace {

// ---------------------------------------------------------------------------
// Parameters (BIKE v5.2, NIST submission 2024-10-10).
// ---------------------------------------------------------------------------

struct bike_params {
    std::uint32_t r;
    std::uint32_t dv;
    std::uint32_t t1;
    double th_k;
    double th_m;
    std::uint32_t delta;
    int iters;
    std::size_t r_size;
    std::size_t n_size;
};

bike_params make_params(bike_parameter_set set) {
    bike_params p{};
    switch (set) {
        case bike_parameter_set::bike1:
            p.r = 12323;
            p.dv = 71;
            p.t1 = 134;
            p.th_k = 11.101432337243956;
            p.th_m = 0.006254868353074983;
            p.delta = 3;
            break;
        case bike_parameter_set::bike3:
            p.r = 24659;
            p.dv = 103;
            p.t1 = 199;
            p.th_k = 13.282669604666431;
            p.th_m = 0.004533882596007288;
            p.delta = 5;
            break;
        case bike_parameter_set::bike5:
            p.r = 40973;
            p.dv = 137;
            p.t1 = 264;
            p.th_k = 15.430866686308178;
            p.th_m = 0.0036083738659016262;
            p.delta = 6;
            break;
    }
    p.iters = 7;
    p.r_size = (static_cast<std::size_t>(p.r) + 7) / 8;
    p.n_size = (static_cast<std::size_t>(p.r) * 2 + 7) / 8;
    return p;
}

// ---------------------------------------------------------------------------
// Bit and byte helpers (LSB-first within each byte, as in the reference).
// ---------------------------------------------------------------------------

bool bit_at(const std::uint8_t* a, std::uint32_t i) {
    return ((a[i >> 3] >> (i & 7)) & 1u) != 0;
}

void set_bit_at(std::uint8_t* a, std::uint32_t i) {
    a[i >> 3] = static_cast<std::uint8_t>(a[i >> 3] | (1u << (i & 7)));
}

std::uint64_t load_word(const std::uint8_t* bytes, std::size_t n_bytes, std::size_t wi) {
    std::uint64_t v = 0;
    for (std::size_t j = 0; j < 8; ++j) {
        const std::size_t idx = wi * 8 + j;
        if (idx < n_bytes) {
            v |= static_cast<std::uint64_t>(bytes[idx]) << (8 * j);
        }
    }
    return v;
}

void mask_top_word(std::uint64_t* words, std::size_t nw, std::uint32_t r) {
    const std::uint32_t rem = r % 64;
    if (rem != 0) {
        words[nw - 1] &= (std::uint64_t{1} << rem) - 1;
    }
}

bool word_bit(const std::uint64_t* w, std::uint32_t i) {
    return ((w[i >> 6] >> (i & 63)) & 1u) != 0;
}

void set_word_bit(std::uint64_t* w, std::uint32_t i) {
    w[i >> 6] |= std::uint64_t{1} << (i & 63);
}

void clear_word_bit(std::uint64_t* w, std::uint32_t i) {
    w[i >> 6] &= ~(std::uint64_t{1} << (i & 63));
}

void xor_word_bit(std::uint64_t* w, std::uint32_t i) {
    w[i >> 6] ^= std::uint64_t{1} << (i & 63);
}

std::uint32_t next_u32(shake256& stream) {
    const std::vector<std::uint8_t> b = stream.squeeze(4);
    return static_cast<std::uint32_t>(b[0]) | (static_cast<std::uint32_t>(b[1]) << 8) |
           (static_cast<std::uint32_t>(b[2]) << 16) | (static_cast<std::uint32_t>(b[3]) << 24);
}

// ---------------------------------------------------------------------------
// Sparse sampling (sampling.c).
// ---------------------------------------------------------------------------

void generate_sparse_rep(std::uint8_t* out, std::size_t out_bytes, std::uint32_t weight,
                         std::uint32_t len, shake256& stream, bool uniform) {
    std::fill(out, out + out_bytes, std::uint8_t{0});

    for (std::int32_t i = static_cast<std::int32_t>(weight) - 1; i >= 0; --i) {
        const std::uint32_t li = len - static_cast<std::uint32_t>(i);
        std::uint32_t rnd = next_u32(stream);

        if (uniform) {
            while (static_cast<std::uint32_t>(rnd - (rnd % li)) > (0u - li)) {
                rnd = next_u32(stream);
            }
            rnd %= li;
        } else {
            rnd = static_cast<std::uint32_t>((static_cast<std::uint64_t>(rnd) * li) >> 32);
        }

        rnd += static_cast<std::uint32_t>(i);

        if (bit_at(out, rnd)) {
            rnd = static_cast<std::uint32_t>(i);
        }
        set_bit_at(out, rnd);
    }
}

// ---------------------------------------------------------------------------
// GF(2)[x] / (x^r + 1) arithmetic.
// ---------------------------------------------------------------------------

void xor_shifted(std::uint64_t* dst, const std::uint64_t* src, std::uint32_t shift,
                 std::size_t nw) {
    const std::uint32_t ws = shift / 64;
    const std::uint32_t bs = shift % 64;
    for (std::size_t i = 0; i < nw; ++i) {
        const std::uint64_t v = src[i];
        dst[ws + i] ^= v << bs;
        if (bs != 0) {
            dst[ws + i + 1] ^= v >> (64 - bs);
        }
    }
}

void cyclic_mul(std::uint8_t* out, const std::uint8_t* a, const std::uint8_t* b,
                const bike_params& p) {
    const std::uint32_t r = p.r;
    const std::size_t nw = (static_cast<std::size_t>(r) + 63) / 64;

    std::vector<std::uint64_t> bw(nw, 0);
    for (std::size_t i = 0; i < nw; ++i) {
        bw[i] = load_word(b, p.r_size, i);
    }
    mask_top_word(bw.data(), nw, r);

    std::vector<std::uint64_t> prod(2 * nw + 2, 0);
    for (std::size_t wi = 0; wi < nw; ++wi) {
        std::uint64_t x = load_word(a, p.r_size, wi);
        while (x != 0) {
            const int bpos = static_cast<int>(std::countr_zero(x));
            xor_shifted(prod.data(), bw.data(), static_cast<std::uint32_t>(wi * 64 + bpos), nw);
            x &= x - 1;
        }
    }

    for (std::uint32_t i = r; i < 2 * r - 1; ++i) {
        if (word_bit(prod.data(), i)) {
            clear_word_bit(prod.data(), i);
            xor_word_bit(prod.data(), i - r);
        }
    }

    for (std::size_t j = 0; j < p.r_size; ++j) {
        out[j] = static_cast<std::uint8_t>((prod[j >> 3] >> (8 * (j & 7))) & 0xFF);
    }
}

void xor_words_at(std::vector<std::uint64_t>& dst, const std::vector<std::uint64_t>& src,
                  std::uint32_t shift) {
    const std::size_t nw = src.size();
    const std::uint32_t ws = shift / 64;
    const std::uint32_t bs = shift % 64;
    for (std::size_t i = 0; i < nw; ++i) {
        const std::uint64_t v = src[i];
        if (ws + i < dst.size()) {
            dst[ws + i] ^= v << bs;
        }
        if (bs != 0 && ws + i + 1 < dst.size()) {
            dst[ws + i + 1] ^= v >> (64 - bs);
        }
    }
}

std::uint32_t poly_degree(const std::vector<std::uint64_t>& w) {
    for (std::size_t i = w.size(); i > 0; --i) {
        if (w[i - 1] != 0) {
            return static_cast<std::uint32_t>((i - 1) * 64 + 63 -
                                              static_cast<std::uint32_t>(std::countl_zero(w[i - 1])));
        }
    }
    return 0xFFFFFFFFu;
}

// Inverse modulo x^r + 1 using the polynomial extended Euclidean algorithm.
void poly_inverse(std::uint8_t* out, const std::uint8_t* a, const bike_params& p) {
    const std::uint32_t r = p.r;
    const std::size_t words = (3 * static_cast<std::size_t>(r) + 256 + 63) / 64;

    std::vector<std::uint64_t> u(words, 0), v(words, 0), g1(words, 0), g2(words, 0);
    for (std::size_t i = 0; i < (p.r_size + 7) / 8 + 1 && i < words; ++i) {
        u[i] = load_word(a, p.r_size, i);
    }
    mask_top_word(u.data(), words, r);

    v[0] = 1;
    v[r / 64] |= std::uint64_t{1} << (r % 64);  // x^r + 1
    g1[0] = 1;

    if (poly_degree(u) == 0xFFFFFFFFu) {
        throw std::runtime_error("bike: h0 is not invertible");
    }

    while (poly_degree(u) != 0) {
        std::uint32_t du = poly_degree(u);
        std::uint32_t dv = poly_degree(v);
        if (du < dv) {
            std::swap(u, v);
            std::swap(g1, g2);
            std::swap(du, dv);
        }
        const std::uint32_t j = du - dv;
        xor_words_at(u, v, j);
        xor_words_at(g1, g2, j);
        if (poly_degree(u) == 0xFFFFFFFFu) {
            throw std::runtime_error("bike: h0 is not invertible");
        }
    }

    for (std::uint32_t i = static_cast<std::uint32_t>(words * 64) - 1; i >= r && i != 0xFFFFFFFFu;
         --i) {
        if (word_bit(g1.data(), i)) {
            clear_word_bit(g1.data(), i);
            xor_word_bit(g1.data(), (i >= 2 * r) ? (i % r) : (i - r));
        }
        if (i == r) {
            break;
        }
    }

    for (std::size_t j = 0; j < p.r_size; ++j) {
        out[j] = static_cast<std::uint8_t>((g1[j >> 3] >> (8 * (j & 7))) & 0xFF);
    }
}

// ---------------------------------------------------------------------------
// Byte/bit conversions and syndrome transposition.
// ---------------------------------------------------------------------------

void byte_to_binary(std::uint8_t* out, const std::uint8_t* in, std::uint32_t length) {
    for (std::uint32_t i = 0; i < length; ++i) {
        out[i] = static_cast<std::uint8_t>((in[i >> 3] >> (i & 7)) & 1u);
    }
}

void binary_to_byte(std::uint8_t* out, const std::uint8_t* in, std::uint32_t length,
                    std::size_t out_bytes) {
    std::fill(out, out + out_bytes, std::uint8_t{0});
    for (std::uint32_t i = 0; i < length; ++i) {
        if (in[i] != 0) {
            out[i >> 3] = static_cast<std::uint8_t>(out[i >> 3] | (1u << (i & 7)));
        }
    }
}

void transpose(std::uint8_t* col, const std::uint8_t* row, std::uint32_t r) {
    col[0] = row[0];
    for (std::uint32_t i = 1; i < r; ++i) {
        col[i] = row[r - i];
    }
}

void split_polynomial(std::uint8_t* e0, std::uint8_t* e1, const std::uint8_t* e,
                      const bike_params& p) {
    std::fill(e0, e0 + p.r_size, std::uint8_t{0});
    std::fill(e1, e1 + p.r_size, std::uint8_t{0});
    for (std::uint32_t i = 0; i < p.r; ++i) {
        if (bit_at(e, i)) {
            set_bit_at(e0, i);
        }
        if (bit_at(e, p.r + i)) {
            set_bit_at(e1, i);
        }
    }
}

// ---------------------------------------------------------------------------
// Hash wrappers (SHA3-384, truncated to 32 bytes).
// ---------------------------------------------------------------------------

std::array<std::uint8_t, 32> hash_384_trunc(std::span<const std::uint8_t> data) {
    const sha3_384_digest digest = sha3_384::hash(data);
    std::array<std::uint8_t, 32> out{};
    std::copy(digest.begin(), digest.begin() + 32, out.begin());
    return out;
}

void function_h(std::uint8_t* e, const std::uint8_t* m, const std::uint8_t* mu,
                const bike_params& p) {
    std::array<std::uint8_t, 64> seed{};
    std::memcpy(seed.data(), m, 32);
    std::memcpy(seed.data() + 32, mu, 32);

    shake256 stream;
    stream.update(seed);
    generate_sparse_rep(e, p.n_size, p.t1, static_cast<std::uint32_t>(2 * p.r), stream, false);
}

void function_l(std::uint8_t* out, const std::uint8_t* e, const bike_params& p) {
    std::vector<std::uint8_t> e0(p.r_size, 0);
    std::vector<std::uint8_t> e1(p.r_size, 0);
    split_polynomial(e0.data(), e1.data(), e, p);

    std::vector<std::uint8_t> joined(2 * p.r_size, 0);
    std::memcpy(joined.data(), e0.data(), p.r_size);
    std::memcpy(joined.data() + p.r_size, e1.data(), p.r_size);

    const auto digest = hash_384_trunc(joined);
    std::memcpy(out, digest.data(), 32);
}

void function_k(std::uint8_t* out, const std::uint8_t* m, const std::uint8_t* c0,
                const std::uint8_t* c1, const bike_params& p) {
    std::vector<std::uint8_t> buffer(64 + p.r_size, 0);
    std::memcpy(buffer.data(), m, 32);
    std::memcpy(buffer.data() + 32, c0, p.r_size);
    std::memcpy(buffer.data() + 32 + p.r_size, c1, 32);

    const auto digest = hash_384_trunc(buffer);
    std::memcpy(out, digest.data(), 32);
}

// ---------------------------------------------------------------------------
// Bit-flipping decoder (decode.c).
// ---------------------------------------------------------------------------

void convert_to_compact(std::uint32_t* out, const std::uint8_t* in, const bike_params& p) {
    std::uint32_t idx = 0;
    for (std::uint32_t i = 0; i < p.r_size; ++i) {
        for (std::uint32_t j = 0; j < 8; ++j) {
            if (i * 8 + j == p.r) {
                break;
            }
            if ((in[i] >> j) & 1) {
                out[idx++] = i * 8 + j;
            }
        }
    }
}

std::uint32_t hamming_weight(const std::uint8_t* s, std::uint32_t length) {
    std::uint32_t count = 0;
    for (std::uint32_t i = 0; i < length; ++i) {
        count += s[i];
    }
    return count;
}

void recompute_syndrome(std::uint8_t* s, std::uint32_t pos, const std::uint32_t* h0,
                        const std::uint32_t* h1, const bike_params& p) {
    const std::uint32_t r = p.r;
    if (pos < r) {
        for (std::uint32_t j = 0; j < p.dv; ++j) {
            if (h0[j] <= pos) {
                s[pos - h0[j]] ^= 1;
            } else {
                s[r - h0[j] + pos] ^= 1;
            }
        }
    } else {
        for (std::uint32_t j = 0; j < p.dv; ++j) {
            if (h1[j] <= (pos - r)) {
                s[(pos - r) - h1[j]] ^= 1;
            } else {
                s[r - h1[j] + (pos - r)] ^= 1;
            }
        }
    }
}

std::uint32_t ctr(const std::uint32_t* h_col, std::uint32_t position, const std::uint8_t* s,
                  const bike_params& p) {
    std::uint32_t count = 0;
    for (std::uint32_t i = 0; i < p.dv; ++i) {
        if (s[(h_col[i] + position) % p.r]) {
            ++count;
        }
    }
    return count;
}

void get_col(std::uint32_t* col, const std::uint32_t* row, const bike_params& p) {
    if (row[0] == 0) {
        col[0] = 0;
        for (std::uint32_t i = 1; i < p.dv; ++i) {
            col[i] = p.r - row[p.dv - i];
        }
    } else {
        for (std::uint32_t i = 0; i < p.dv; ++i) {
            col[i] = p.r - row[p.dv - 1 - i];
        }
    }
}

void flip_adjusted_error_position(std::uint8_t* e, std::uint32_t position, const bike_params& p) {
    std::uint32_t adjusted = position;
    const std::uint32_t r = p.r;
    if (position != 0 && position != r) {
        adjusted = (position > r) ? (static_cast<std::uint32_t>(3 * r) - position) : (r - position);
    }
    e[adjusted] ^= 1;
}

void bf_iter(std::uint8_t* e, std::uint8_t* s, std::uint32_t threshold, const std::uint32_t* h0,
             const std::uint32_t* h1, const std::uint32_t* h0_col, const std::uint32_t* h1_col,
             const bike_params& p) {
    std::vector<std::uint8_t> pos(2 * static_cast<std::size_t>(p.r), 0);

    for (std::uint32_t j = 0; j < p.r; ++j) {
        if (ctr(h0_col, j, s, p) >= threshold) {
            flip_adjusted_error_position(e, j, p);
            pos[j] = 1;
        }
    }
    for (std::uint32_t j = 0; j < p.r; ++j) {
        if (ctr(h1_col, j, s, p) >= threshold) {
            flip_adjusted_error_position(e, p.r + j, p);
            pos[p.r + j] = 1;
        }
    }

    for (std::uint32_t j = 0; j < 2 * p.r; ++j) {
        if (pos[j] == 1) {
            recompute_syndrome(s, j, h0, h1, p);
        }
    }
}

int bf_decoder(std::uint8_t* e, std::uint8_t* s, const std::uint32_t* h0,
               const std::uint32_t* h1, const bike_params& p) {
    std::fill(e, e + 2 * static_cast<std::size_t>(p.r), std::uint8_t{0});

    std::vector<std::uint32_t> h0_col(p.dv, 0);
    std::vector<std::uint32_t> h1_col(p.dv, 0);
    get_col(h0_col.data(), h0, p);
    get_col(h1_col.data(), h1, p);

    const double mid = static_cast<double>((p.dv + 1) / 2);
    std::array<double, 7> lower{};
    const double t0 = p.th_k + p.th_m * static_cast<double>(hamming_weight(s, p.r));
    const double x = (t0 - mid) / 3.0;
    lower[0] = t0 + p.delta;
    lower[1] = lower[0] - x;
    lower[2] = lower[1] - x;
    for (int i = 3; i < p.iters; ++i) {
        lower[static_cast<std::size_t>(i)] = mid + p.delta;
    }

    for (int i = 0; i < p.iters; ++i) {
        const double current =
            p.th_k + p.th_m * static_cast<double>(hamming_weight(s, p.r));
        const std::uint32_t threshold =
            static_cast<std::uint32_t>(std::ceil(std::max(lower[static_cast<std::size_t>(i)], current)));
        bf_iter(e, s, threshold, h0, h1, h0_col.data(), h1_col.data(), p);
    }

    return hamming_weight(s, p.r) == 0 ? 0 : 1;
}

// ---------------------------------------------------------------------------
// KEM glue.
// ---------------------------------------------------------------------------

void compute_syndrome(std::uint8_t* syndrome, const std::uint8_t* c0, const std::uint8_t* h0,
                      const bike_params& p) {
    std::vector<std::uint8_t> s0(p.r_size, 0);
    cyclic_mul(s0.data(), c0, h0, p);

    std::vector<std::uint8_t> s_bin(p.r, 0);
    byte_to_binary(s_bin.data(), s0.data(), p.r);
    transpose(syndrome, s_bin.data(), p.r);
}

}  // namespace

// ---------------------------------------------------------------------------
// Public API.
// ---------------------------------------------------------------------------

bike_sizes bike_sizes_for(bike_parameter_set set) noexcept {
    const bike_params p = make_params(set);
    bike_sizes sizes{};
    sizes.public_key_bytes = p.r_size;
    sizes.secret_key_bytes = 2 * p.r_size + 64;
    sizes.ciphertext_bytes = p.r_size + 32;
    sizes.shared_secret_bytes = 32;
    sizes.seed_bytes = 64;
    sizes.coins_bytes = 32;
    return sizes;
}

bike_keypair bike_keygen(bike_parameter_set set, std::span<const std::uint8_t> seeds) {
    const bike_params p = make_params(set);
    const bike_sizes sizes = bike_sizes_for(set);

    if (seeds.size() != 64) {
        throw std::invalid_argument("bike_keygen: seeds must be 64 bytes");
    }

    bike_keypair pair;
    pair.public_key.assign(sizes.public_key_bytes, 0);
    pair.secret_key.assign(sizes.secret_key_bytes, 0);

    std::uint8_t* h0 = pair.secret_key.data();
    std::uint8_t* h1 = h0 + p.r_size;
    std::uint8_t* mu = h1 + p.r_size;
    std::uint8_t* sigma = mu + 32;

    shake256 stream;
    stream.update(seeds.subspan(0, 32));
    generate_sparse_rep(h0, p.r_size, p.dv, p.r, stream, true);
    generate_sparse_rep(h1, p.r_size, p.dv, p.r, stream, true);

    std::memcpy(sigma, seeds.data() + 32, 32);

    std::vector<std::uint8_t> inv_h0(p.r_size, 0);
    poly_inverse(inv_h0.data(), h0, p);
    cyclic_mul(pair.public_key.data(), h1, inv_h0.data(), p);

    std::memcpy(mu, pair.public_key.data(), 32);

    return pair;
}

bike_encapsulation bike_encapsulate(bike_parameter_set set,
                                    std::span<const std::uint8_t> public_key,
                                    std::span<const std::uint8_t> coins) {
    const bike_params p = make_params(set);
    const bike_sizes sizes = bike_sizes_for(set);

    if (public_key.size() != sizes.public_key_bytes) {
        throw std::invalid_argument("bike_encapsulate: wrong public key length");
    }
    if (coins.size() != 32) {
        throw std::invalid_argument("bike_encapsulate: coins must be 32 bytes");
    }

    const std::uint8_t* h = public_key.data();
    const std::uint8_t* m = coins.data();

    std::vector<std::uint8_t> e(p.n_size, 0);
    function_h(e.data(), m, h, p);

    std::vector<std::uint8_t> e0(p.r_size, 0);
    std::vector<std::uint8_t> e1(p.r_size, 0);
    split_polynomial(e0.data(), e1.data(), e.data(), p);

    bike_encapsulation result;
    result.ciphertext.assign(sizes.ciphertext_bytes, 0);
    result.shared_secret.assign(sizes.shared_secret_bytes, 0);

    std::uint8_t* c0 = result.ciphertext.data();
    std::uint8_t* c1 = c0 + p.r_size;

    cyclic_mul(c0, e1.data(), h, p);
    for (std::size_t i = 0; i < p.r_size; ++i) {
        c0[i] = static_cast<std::uint8_t>(c0[i] ^ e0[i]);
    }

    std::vector<std::uint8_t> l_value(32, 0);
    function_l(l_value.data(), e.data(), p);
    for (std::size_t i = 0; i < 32; ++i) {
        c1[i] = static_cast<std::uint8_t>(l_value[i] ^ m[i]);
    }

    function_k(result.shared_secret.data(), m, c0, c1, p);
    return result;
}

std::vector<std::uint8_t> bike_decapsulate(bike_parameter_set set,
                                           std::span<const std::uint8_t> secret_key,
                                           std::span<const std::uint8_t> ciphertext) {
    const bike_params p = make_params(set);
    const bike_sizes sizes = bike_sizes_for(set);

    if (secret_key.size() != sizes.secret_key_bytes) {
        throw std::invalid_argument("bike_decapsulate: wrong secret key length");
    }
    if (ciphertext.size() != sizes.ciphertext_bytes) {
        throw std::invalid_argument("bike_decapsulate: wrong ciphertext length");
    }

    const std::uint8_t* h0 = secret_key.data();
    const std::uint8_t* h1 = h0 + p.r_size;
    const std::uint8_t* mu = h1 + p.r_size;
    const std::uint8_t* sigma = mu + 32;

    const std::uint8_t* c0 = ciphertext.data();
    const std::uint8_t* c1 = c0 + p.r_size;

    std::vector<std::uint32_t> h0_compact(p.dv, 0);
    std::vector<std::uint32_t> h1_compact(p.dv, 0);
    convert_to_compact(h0_compact.data(), h0, p);
    convert_to_compact(h1_compact.data(), h1, p);

    std::vector<std::uint8_t> syndrome(p.r, 0);
    compute_syndrome(syndrome.data(), c0, h0, p);

    std::vector<std::uint8_t> e_bits(2 * static_cast<std::size_t>(p.r), 0);
    bf_decoder(e_bits.data(), syndrome.data(), h0_compact.data(), h1_compact.data(), p);

    std::vector<std::uint8_t> e_prime(p.n_size, 0);
    binary_to_byte(e_prime.data(), e_bits.data(), static_cast<std::uint32_t>(2 * p.r), p.n_size);

    std::vector<std::uint8_t> l_value(32, 0);
    function_l(l_value.data(), e_prime.data(), p);

    std::array<std::uint8_t, 32> m_prime{};
    for (std::size_t i = 0; i < 32; ++i) {
        m_prime[i] = static_cast<std::uint8_t>(c1[i] ^ l_value[i]);
    }

    std::vector<std::uint8_t> e_recomputed(p.n_size, 0);
    function_h(e_recomputed.data(), m_prime.data(), mu, p);

    const bool failed = std::memcmp(e_recomputed.data(), e_prime.data(), p.n_size) != 0;

    std::vector<std::uint8_t> shared_secret(32, 0);
    function_k(shared_secret.data(), failed ? sigma : m_prime.data(), c0, c1, p);
    return shared_secret;
}

}  // namespace crypto_static_lib
