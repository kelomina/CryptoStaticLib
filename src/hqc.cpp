#include <crypto_static_lib/hqc.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <vector>

#include <crypto_static_lib/sha3.h>

#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

// ---------------------------------------------------------------- parameters

constexpr std::uint16_t kRsPoly128[] = {
    74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242,
    97, 199, 87, 113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1};

constexpr std::uint16_t kRsPoly192[] = {
    56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231,
    112, 11, 231, 1, 144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1};

constexpr std::uint16_t kRsPoly256[] = {
    35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98,
    51, 188, 230, 82, 164, 117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138,
    216, 182, 225, 145, 100, 244, 5, 142, 213, 238, 15, 150, 59, 28, 244, 222,
    252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1};

struct params {
    std::uint32_t n;
    std::uint32_t n1;
    std::uint32_t n2;
    std::uint32_t n1n2;
    std::uint32_t omega;
    std::uint32_t omega_e;
    std::uint32_t omega_r;
    std::uint32_t k;
    std::uint32_t t;
    std::uint32_t n_mu;
    std::uint32_t rejection;
    const std::uint16_t* rs_poly;
    std::size_t rs_len;

    std::size_t n_bytes;     // ceil(n / 8)
    std::size_t n_words;     // ceil(n / 64)
    std::size_t n1_words;    // ceil(n1 / 8)
    std::size_t n1n2_bytes;  // ceil(n1*n2 / 8)
    std::size_t n1n2_words;  // ceil(n1*n2 / 64)
    std::size_t public_key_bytes;
    std::size_t ciphertext_bytes;
};

params make_params(hqc_parameter_set set) {
    params p{};
    switch (set) {
        case hqc_parameter_set::hqc_128:
            p.n = 17669;
            p.n1 = 46;
            p.n2 = 384;
            p.omega = 67;
            p.omega_e = 76;
            p.omega_r = 76;
            p.k = 16;
            p.t = 15;
            p.n_mu = 243079;
            p.rejection = 16767881;
            p.rs_poly = kRsPoly128;
            p.rs_len = 31;
            break;
        case hqc_parameter_set::hqc_192:
            p.n = 35851;
            p.n1 = 56;
            p.n2 = 640;
            p.omega = 101;
            p.omega_e = 114;
            p.omega_r = 114;
            p.k = 24;
            p.t = 16;
            p.n_mu = 119800;
            p.rejection = 16742417;
            p.rs_poly = kRsPoly192;
            p.rs_len = 33;
            break;
        case hqc_parameter_set::hqc_256:
            p.n = 57637;
            p.n1 = 90;
            p.n2 = 640;
            p.omega = 132;
            p.omega_e = 150;
            p.omega_r = 150;
            p.k = 32;
            p.t = 29;
            p.n_mu = 74517;
            p.rejection = 16772367;
            p.rs_poly = kRsPoly256;
            p.rs_len = 59;
            break;
    }
    p.n1n2 = p.n1 * p.n2;
    p.n_bytes = (p.n + 7) / 8;
    p.n_words = (p.n + 63) / 64;
    p.n1_words = (p.n1 + 7) / 8;
    p.n1n2_bytes = (p.n1n2 + 7) / 8;
    p.n1n2_words = (p.n1n2 + 63) / 64;
    p.public_key_bytes = 32 + p.n_bytes;
    p.ciphertext_bytes = p.n_bytes + p.n1n2_bytes + 16;
    return p;
}

// ---------------------------------------------------------------- bit vectors

using vec = std::vector<std::uint64_t>;

inline std::span<const std::uint8_t> as_bytes(const std::uint8_t* p, std::size_t n) {
    return std::span<const std::uint8_t>(p, n);
}

inline std::span<std::uint8_t> as_mut_bytes(std::uint8_t* p, std::size_t n) {
    return std::span<std::uint8_t>(p, n);
}

std::uint64_t last_word_mask(std::uint32_t bits) {
    const std::uint32_t rem = bits & 63u;
    return rem == 0 ? ~std::uint64_t{0} : (std::uint64_t{1} << rem) - 1;
}

void from_bytes(vec& v, const std::uint8_t* bytes, std::size_t nbytes) {
    const std::size_t words = (nbytes + 7) / 8;
    v.assign(words, 0);
    for (std::size_t j = 0; j < nbytes; ++j) {
        v[j / 8] |= static_cast<std::uint64_t>(bytes[j]) << (8 * (j % 8));
    }
}

void to_bytes(std::uint8_t* bytes, const vec& v, std::size_t nbytes) {
    for (std::size_t j = 0; j < nbytes; ++j) {
        bytes[j] = static_cast<std::uint8_t>(v[j / 8] >> (8 * (j % 8)));
    }
}

void vect_add(vec& out, const vec& a, const vec& b, std::size_t words) {
    for (std::size_t i = 0; i < words; ++i) {
        out[i] = a[i] ^ b[i];
    }
}

void vect_truncate(vec& v, const params& p) {
    const std::size_t full = p.n1n2 / 64;
    const std::size_t rem = p.n1n2 % 64;
    std::size_t index = full;
    if (rem != 0) {
        v[index] &= (std::uint64_t{1} << rem) - 1;
        ++index;
    }
    for (std::size_t i = index; i < v.size(); ++i) {
        v[i] = 0;
    }
}

// ---------------------------------------------------------------- GF(2^8)

// Field polynomial x^8 + x^4 + x^3 + x + 1 (0x11B), primitive element 0x03.
std::uint16_t gf_mul(std::uint16_t a, std::uint16_t b) {
    std::uint32_t x = a & 0xFFu;
    std::uint32_t y = b & 0xFFu;
    std::uint32_t product = 0;
    for (int i = 0; i < 8; ++i) {
        if ((y & 1u) != 0) {
            product ^= x;
        }
        y >>= 1;
        x <<= 1;
        if ((x & 0x100u) != 0) {
            x ^= 0x11Bu;
        }
    }
    return static_cast<std::uint16_t>(product & 0xFFu);
}

std::uint16_t gf_inverse(std::uint16_t a) {
    // a^(2^8 - 2) = a^254
    std::uint16_t result = 1;
    std::uint16_t base = a;
    unsigned exponent = 254;
    while (exponent != 0) {
        if ((exponent & 1u) != 0) {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    return result;
}

const std::array<std::uint16_t, 256>& gf_exp_table() {
    static const std::array<std::uint16_t, 256> table = [] {
        std::array<std::uint16_t, 256> values{};
        std::uint16_t value = 1;
        for (std::size_t i = 0; i < 255; ++i) {
            values[i] = value;
            value = gf_mul(value, 0x03);
        }
        values[255] = 1;
        return values;
    }();
    return table;
}

inline std::uint16_t alpha_pow(std::uint32_t exponent) {
    return gf_exp_table()[exponent % 255];
}

// ---------------------------------------------------------------- Reed-Solomon

void rs_encode(vec& cdw, const std::uint8_t* message, const params& p) {
    std::array<std::uint8_t, 90> parity{};
    const std::size_t feedback = static_cast<std::size_t>(p.n1 - p.k);
    for (std::size_t i = 0; i < p.k; ++i) {
        const std::uint8_t gate = static_cast<std::uint8_t>(message[p.k - 1 - i] ^ parity[feedback - 1]);
        for (std::size_t j = feedback - 1; j != 0; --j) {
            parity[j] = static_cast<std::uint8_t>(parity[j - 1] ^
                                                  gf_mul(gate, p.rs_poly[j]));
        }
        parity[0] = static_cast<std::uint8_t>(gf_mul(gate, p.rs_poly[0]));
    }
    std::array<std::uint8_t, 90> codeword{};
    std::memcpy(codeword.data() + feedback, message, p.k);
    std::memcpy(codeword.data(), parity.data(), feedback);

    std::fill(cdw.begin(), cdw.end(), 0);
    for (std::size_t j = 0; j < p.n1; ++j) {
        cdw[j / 8] |= static_cast<std::uint64_t>(codeword[j]) << (8 * (j % 8));
    }
}

void rs_decode(std::uint8_t* message, const vec& cdw, const params& p) {
    std::array<std::uint8_t, 90> received{};
    for (std::size_t j = 0; j < p.n1; ++j) {
        received[j] = static_cast<std::uint8_t>(cdw[j / 8] >> (8 * (j % 8)));
    }

    std::array<std::uint16_t, 58> syndrome{};
    for (std::size_t i = 0; i < 2 * p.t; ++i) {
        const std::uint16_t point = alpha_pow(static_cast<std::uint32_t>(i + 1));
        std::uint16_t accumulator = received[0];
        std::uint16_t power = 1;
        for (std::size_t j = 1; j < p.n1; ++j) {
            power = gf_mul(power, point);
            accumulator ^= gf_mul(received[j], power);
        }
        syndrome[i] = accumulator;
    }

    // Berlekamp-Massey (no-inversion variant), matching the reference layout.
    std::array<std::uint16_t, 30> sigma{};
    std::array<std::uint16_t, 30> sigma_mu{};
    std::array<std::uint16_t, 30> x_sigma_rho{};
    sigma[0] = 1;
    x_sigma_rho[1] = 1;
    std::uint16_t deg_sigma = 0;
    std::uint16_t deg_sigma_mu = 0;
    std::uint16_t deg_sigma_rho = 0;
    std::uint16_t rho = static_cast<std::uint16_t>(-1);
    std::uint16_t d_rho = 1;
    std::uint16_t d_mu = syndrome[0];

    for (std::uint32_t mu = 0; mu < 2 * p.t; ++mu) {
        const std::uint16_t d_nonzero_mask =
            static_cast<std::uint16_t>(-static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(-d_mu) >> 15));

        sigma_mu = sigma;
        deg_sigma_mu = deg_sigma;

        const std::uint16_t d_mu_over_d_rho = gf_mul(d_mu, gf_inverse(d_rho));
        for (std::uint32_t i = 1; (i <= mu + 1) && (i <= p.t); ++i) {
            sigma[i] ^= gf_mul(d_mu_over_d_rho, x_sigma_rho[i]);
        }

        const std::uint16_t deg_x_sigma_rho = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(mu) - rho) + deg_sigma_rho);
        const std::uint16_t degree_diff =
            static_cast<std::uint16_t>(deg_sigma_mu - deg_x_sigma_rho);
        const std::uint16_t deg_would_grow_mask = static_cast<std::uint16_t>(
            -static_cast<std::int32_t>(degree_diff >> 15));
        const std::uint16_t promote_mask = static_cast<std::uint16_t>(
            d_nonzero_mask & deg_would_grow_mask);

        deg_sigma ^= static_cast<std::uint16_t>(promote_mask & (deg_x_sigma_rho ^ deg_sigma));

        const std::uint16_t not_promote = static_cast<std::uint16_t>(~promote_mask);
        for (std::uint32_t i = p.t; i != 0; --i) {
            x_sigma_rho[i] = static_cast<std::uint16_t>(
                (promote_mask & sigma_mu[i - 1]) ^ (not_promote & x_sigma_rho[i - 1]));
        }
        deg_sigma_rho ^= static_cast<std::uint16_t>(promote_mask & (deg_sigma_mu ^ deg_sigma_rho));
        rho ^= static_cast<std::uint16_t>(promote_mask & (static_cast<std::uint16_t>(mu) ^ rho));
        d_rho ^= static_cast<std::uint16_t>(promote_mask & (d_mu ^ d_rho));

        if (mu + 1 < 2 * p.t) {
            d_mu = syndrome[mu + 1];
            for (std::uint32_t i = 1; (i <= mu + 1) && (i <= p.t); ++i) {
                d_mu ^= gf_mul(sigma[i], syndrome[mu + 1 - i]);
            }
        }
    }

    // Chien search over the message positions.
    std::array<std::uint8_t, 32> error_position{};
    for (std::size_t i = 0; i < p.k; ++i) {
        const std::uint32_t position = static_cast<std::uint32_t>((p.n1 - p.k) + i);
        const std::uint16_t beta = alpha_pow((255u - (position % 255u)) % 255u);
        std::uint16_t value = sigma[0];
        std::uint16_t power = 1;
        for (std::uint32_t j = 1; j <= p.t; ++j) {
            power = gf_mul(power, beta);
            value ^= gf_mul(sigma[j], power);
        }
        error_position[i] = static_cast<std::uint8_t>(value == 0 ? 1 : 0);
    }

    // Forney: Z(x) and the odd part of sigma(x).
    std::array<std::uint16_t, 30> z{};
    z[0] = 1;
    for (std::uint32_t i = 0; i < p.t; ++i) {
        std::uint16_t value = syndrome[i];
        for (std::uint32_t j = 0; j < i; ++j) {
            value ^= gf_mul(sigma[j + 1], syndrome[i - 1 - j]);
        }
        value ^= sigma[i + 1];
        z[i + 1] = value;
    }
    std::array<std::uint16_t, 30> sigma_odd{};
    for (std::uint32_t i = 1; i <= p.t; i += 2) {
        sigma_odd[i] = sigma[i];
    }

    std::array<std::uint8_t, 32> numerator{};
    std::array<std::uint8_t, 32> denominator{};
    for (std::size_t i = 0; i < p.k; ++i) {
        const std::uint32_t position = static_cast<std::uint32_t>((p.n1 - p.k) + i);
        const std::uint16_t beta = alpha_pow((255u - (position % 255u)) % 255u);

        std::uint16_t power = 1;
        std::uint16_t num = z[0];
        std::uint16_t den = sigma_odd[0];
        for (std::uint32_t j = 1; j <= p.t; ++j) {
            power = gf_mul(power, beta);
            num ^= gf_mul(z[j], power);
            den ^= gf_mul(sigma_odd[j], power);
        }
        numerator[i] = static_cast<std::uint8_t>(num & 0xFFu);
        denominator[i] = static_cast<std::uint8_t>(den & 0xFFu);
    }

    // Batch inversion (zero denominators mapped to 1).
    std::array<std::uint8_t, 32> prefix{};
    std::uint8_t accumulator = 1;
    for (std::size_t i = 0; i < p.k; ++i) {
        const std::uint8_t safe = static_cast<std::uint8_t>(
            denominator[i] | static_cast<std::uint8_t>(denominator[i] == 0 ? 1 : 0));
        prefix[i] = accumulator;
        accumulator = static_cast<std::uint8_t>(gf_mul(accumulator, safe));
    }
    const std::uint8_t inverse_all = static_cast<std::uint8_t>(gf_inverse(accumulator));
    std::array<std::uint8_t, 32> inverse_denominator{};
    std::uint8_t suffix = 1;
    for (std::size_t i = p.k; i-- > 0;) {
        const std::uint8_t safe = static_cast<std::uint8_t>(
            denominator[i] | static_cast<std::uint8_t>(denominator[i] == 0 ? 1 : 0));
        const std::uint8_t product = static_cast<std::uint8_t>(gf_mul(prefix[i], suffix));
        inverse_denominator[i] = static_cast<std::uint8_t>(gf_mul(product, inverse_all));
        suffix = static_cast<std::uint8_t>(gf_mul(suffix, safe));
    }

    for (std::size_t i = 0; i < p.k; ++i) {
        std::uint8_t correction = 0;
        if (error_position[i] != 0 && denominator[i] != 0) {
            correction = static_cast<std::uint8_t>(
                gf_mul(numerator[i], inverse_denominator[i]));
        }
        message[i] = static_cast<std::uint8_t>(
            received[(p.n1 - p.k) + i] ^ correction);
    }
}

// ---------------------------------------------------------------- Reed-Muller RM(1,7)

std::int32_t bit0_mask(std::int32_t value) {
    return -static_cast<std::int32_t>(value & 1);
}

void rm_encode_byte(std::uint32_t words[4], std::uint8_t message) {
    const std::int32_t m = message;
    std::int32_t first = bit0_mask(m >> 7);
    first ^= bit0_mask(m >> 0) & 0x55555555;
    first ^= bit0_mask(m >> 1) & 0x33333333;
    first ^= bit0_mask(m >> 2) & 0x0f0f0f0f;
    first ^= bit0_mask(m >> 3) & static_cast<std::int32_t>(0xff00ff00u);
    first ^= bit0_mask(m >> 4) & static_cast<std::int32_t>(0xffff0000u);
    const std::int32_t w0 = first;
    const std::int32_t w1 = first ^ bit0_mask(m >> 5);
    const std::int32_t w3 = w1 ^ bit0_mask(m >> 6);
    const std::int32_t w2 = w3 ^ bit0_mask(m >> 5);
    words[0] = static_cast<std::uint32_t>(w0);
    words[1] = static_cast<std::uint32_t>(w1);
    words[2] = static_cast<std::uint32_t>(w2);
    words[3] = static_cast<std::uint32_t>(w3);
}

void hadamard(std::int16_t* src, std::int16_t* dst) {
    std::int16_t* p1 = src;
    std::int16_t* p2 = dst;
    for (int pass = 0; pass < 7; ++pass) {
        for (int i = 0; i < 64; ++i) {
            p2[i] = static_cast<std::int16_t>(p1[2 * i] + p1[2 * i + 1]);
            p2[i + 64] = static_cast<std::int16_t>(p1[2 * i] - p1[2 * i + 1]);
        }
        std::int16_t* previous = p1;
        p1 = p2;
        p2 = previous;
    }
}

std::int32_t find_peak(const std::int16_t* transform) {
    std::int32_t peak_abs = 0;
    std::int32_t peak_value = 0;
    std::int32_t peak_pos = 0;
    for (std::int32_t i = 0; i < 128; ++i) {
        const std::int32_t value = transform[i];
        const std::int32_t pos_mask = -(value > 0 ? 1 : 0);
        const std::int32_t absolute = (pos_mask & value) | (~pos_mask & -value);
        if (absolute > peak_abs) {
            peak_abs = absolute;
            peak_value = value;
            peak_pos = i;
        }
    }
    return peak_pos | (128 * (peak_value > 0 ? 1 : 0));
}

void rm_encode(vec& cdw, const std::uint8_t* message, const params& p) {
    const std::size_t multiplicity = p.n2 / 128;
    std::vector<std::uint8_t> bytes(p.n1n2_bytes, 0);
    for (std::size_t i = 0; i < p.n1; ++i) {
        std::uint32_t words[4];
        rm_encode_byte(words, message[i]);
        std::uint8_t* base = bytes.data() + (i * multiplicity) * 16;
        for (std::size_t copy = 0; copy < multiplicity; ++copy) {
            std::uint8_t* dst = base + copy * 16;
            for (int part = 0; part < 4; ++part) {
                dst[4 * part + 0] = static_cast<std::uint8_t>(words[part]);
                dst[4 * part + 1] = static_cast<std::uint8_t>(words[part] >> 8);
                dst[4 * part + 2] = static_cast<std::uint8_t>(words[part] >> 16);
                dst[4 * part + 3] = static_cast<std::uint8_t>(words[part] >> 24);
            }
        }
    }
    from_bytes(cdw, bytes.data(), p.n1n2_bytes);
}

void rm_decode(std::uint8_t* message, const vec& cdw, const params& p) {
    const std::size_t multiplicity = p.n2 / 128;
    std::vector<std::uint8_t> bytes(p.n1n2_bytes, 0);
    to_bytes(bytes.data(), cdw, p.n1n2_bytes);
    for (std::size_t i = 0; i < p.n1; ++i) {
        std::int16_t expanded[128];
        std::int16_t transform[128];
        for (int index = 0; index < 128; ++index) {
            expanded[index] = 0;
        }
        for (std::size_t copy = 0; copy < multiplicity; ++copy) {
            const std::uint8_t* source = bytes.data() + ((i * multiplicity) + copy) * 16;
            for (int part = 0; part < 4; ++part) {
                const std::uint32_t word =
                    static_cast<std::uint32_t>(source[4 * part]) |
                    (static_cast<std::uint32_t>(source[4 * part + 1]) << 8) |
                    (static_cast<std::uint32_t>(source[4 * part + 2]) << 16) |
                    (static_cast<std::uint32_t>(source[4 * part + 3]) << 24);
                for (int bit = 0; bit < 32; ++bit) {
                    expanded[part * 32 + bit] = static_cast<std::int16_t>(
                        expanded[part * 32 + bit] + ((word >> (bit ^ 7)) & 1u));
                }
            }
        }
        hadamard(expanded, transform);
        transform[0] = static_cast<std::int16_t>(
            transform[0] - static_cast<std::int16_t>(64 * multiplicity));
        message[i] = static_cast<std::uint8_t>(find_peak(transform));
    }
}

// ---------------------------------------------------------------- concatenated code

void code_encode(vec& codeword, const std::uint8_t* message, const params& p) {
    vec intermediate(p.n1_words, 0);
    rs_encode(intermediate, message, p);
    std::array<std::uint8_t, 90> rs_bytes{};
    for (std::size_t j = 0; j < p.n1; ++j) {
        rs_bytes[j] = static_cast<std::uint8_t>(intermediate[j / 8] >> (8 * (j % 8)));
    }
    rm_encode(codeword, rs_bytes.data(), p);
}

void code_decode(std::uint8_t* message, const vec& codeword, const params& p) {
    std::vector<std::uint8_t> rm_bytes(p.n1, 0);
    rm_decode(rm_bytes.data(), codeword, p);
    vec intermediate(p.n1_words, 0);
    from_bytes(intermediate, rm_bytes.data(), p.n1);
    rs_decode(message, intermediate, p);
}

// ---------------------------------------------------------------- sampling

std::uint32_t is_equal(std::uint32_t a, std::uint32_t b) {
    return 1u ^ (((a - b) | (b - a)) >> 31);
}

std::uint32_t is_less(std::uint32_t a, std::uint32_t b) {
    return (a - b) >> 31;
}

std::uint32_t barrett_reduce(std::uint32_t x, const params& p) {
    const std::uint64_t q = (static_cast<std::uint64_t>(x) * p.n_mu) >> 32;
    std::uint32_t r = x - static_cast<std::uint32_t>(q * p.n);
    const std::uint32_t reduce_flag = (((r - p.n) >> 31) ^ 1u);
    const std::uint32_t mask = 0u - reduce_flag;
    r -= mask & p.n;
    return r;
}

void sample_support1(shake256& xof, std::uint32_t* support, std::uint32_t weight,
                     const params& p) {
    std::uint8_t random_bytes[3];
    for (std::uint32_t i = 0; i < weight;) {
        xof.squeeze(as_mut_bytes(random_bytes, sizeof(random_bytes)));
        std::uint32_t candidate = static_cast<std::uint32_t>(random_bytes[0]) |
                                  (static_cast<std::uint32_t>(random_bytes[1]) << 8) |
                                  (static_cast<std::uint32_t>(random_bytes[2]) << 16);
        std::uint32_t accept = is_less(candidate, p.rejection);
        candidate = barrett_reduce(candidate, p);
        std::uint32_t found = 0;
        for (std::uint32_t j = 0; j < i; ++j) {
            found |= is_equal(support[j], candidate);
        }
        accept &= found ^ 1u;
        support[i] = candidate;
        i += accept;
    }
}

void sample_support2(shake256& xof, std::uint32_t* support, std::uint32_t weight,
                     const params& p) {
    std::vector<std::uint8_t> buffer(static_cast<std::size_t>(4) * weight);
    xof.squeeze(as_mut_bytes(buffer.data(), buffer.size()));
    std::vector<std::uint32_t> random(weight);
    for (std::uint32_t i = 0; i < weight; ++i) {
        random[i] = static_cast<std::uint32_t>(buffer[4 * i]) |
                    (static_cast<std::uint32_t>(buffer[4 * i + 1]) << 8) |
                    (static_cast<std::uint32_t>(buffer[4 * i + 2]) << 16) |
                    (static_cast<std::uint32_t>(buffer[4 * i + 3]) << 24);
    }
    for (std::uint32_t i = 0; i < weight; ++i) {
        const std::uint64_t scaled =
            (static_cast<std::uint64_t>(random[i]) * (p.n - i)) >> 32;
        support[i] = i + static_cast<std::uint32_t>(scaled);
    }
    for (std::int32_t i = static_cast<std::int32_t>(weight) - 2; i >= 0; --i) {
        std::uint32_t found = 0;
        for (std::uint32_t j = static_cast<std::uint32_t>(i) + 1; j < weight; ++j) {
            found |= is_equal(support[j], support[i]);
        }
        const std::uint32_t mask = 0u - found;
        support[i] = (mask & static_cast<std::uint32_t>(i)) ^ (~mask & support[i]);
    }
}

void write_support(vec& v, const std::uint32_t* support, std::uint32_t weight) {
    for (std::uint32_t i = 0; i < weight; ++i) {
        v[support[i] >> 6] |= std::uint64_t{1} << (support[i] & 63u);
    }
}

void sample_fixed_weight1(shake256& xof, vec& v, std::uint32_t weight, const params& p) {
    std::vector<std::uint32_t> support(weight);
    sample_support1(xof, support.data(), weight, p);
    write_support(v, support.data(), weight);
}

void sample_fixed_weight2(shake256& xof, vec& v, std::uint32_t weight, const params& p) {
    std::vector<std::uint32_t> support(weight);
    sample_support2(xof, support.data(), weight, p);
    write_support(v, support.data(), weight);
}

void set_random(shake256& xof, vec& v, const params& p) {
    std::vector<std::uint8_t> buffer(p.n_bytes);
    xof.squeeze(as_mut_bytes(buffer.data(), buffer.size()));
    from_bytes(v, buffer.data(), p.n_bytes);
    v[p.n_words - 1] &= last_word_mask(p.n);
}

// ---------------------------------------------------------------- GF(2)[x] / (x^n - 1)

void schoolbook_mul(std::uint64_t* r, const std::uint64_t* a, const std::uint64_t* b,
                    std::size_t n) {
    std::memset(r, 0, 2 * n * sizeof(std::uint64_t));
    for (std::size_t i = 0; i < n; ++i) {
        const std::uint64_t ai = a[i];
        for (int bit = 0; bit < 64; ++bit) {
            const std::uint64_t mask = std::uint64_t{0} - ((ai >> bit) & 1u);
            const std::size_t base = i;
            if (bit == 0) {
                for (std::size_t j = 0; j < n; ++j) {
                    r[base + j] ^= b[j] & mask;
                }
            } else {
                const int inverse = 64 - bit;
                for (std::size_t j = 0; j < n; ++j) {
                    r[base + j] ^= (b[j] << bit) & mask;
                    r[base + j + 1] ^= (b[j] >> inverse) & mask;
                }
            }
        }
    }
}

void karatsuba_mul(std::uint64_t* r, const std::uint64_t* a, const std::uint64_t* b,
                   std::size_t n, std::uint64_t* scratch) {
    if (n <= 16) {
        schoolbook_mul(r, a, b, n);
        return;
    }
    const std::size_t m = n >> 1;
    const std::size_t n0 = m;
    const std::size_t n1 = n - m;

    std::uint64_t* z0 = scratch;
    std::uint64_t* z2 = z0 + 2 * n;
    std::uint64_t* zmid = z2 + 2 * n;
    std::uint64_t* ta = zmid + 2 * n;
    std::uint64_t* tb = ta + n;
    std::uint64_t* child = scratch + 8 * n;

    karatsuba_mul(z0, a, b, n0, child);
    karatsuba_mul(z2, a + m, b + m, n1, child);

    for (std::size_t i = 0; i < n1; ++i) {
        const std::uint64_t low_a = (i < n0) ? a[i] : 0;
        const std::uint64_t low_b = (i < n0) ? b[i] : 0;
        ta[i] = low_a ^ a[m + i];
        tb[i] = low_b ^ b[m + i];
    }
    karatsuba_mul(zmid, ta, tb, n1, child);

    std::memset(r, 0, 2 * n * sizeof(std::uint64_t));
    for (std::size_t i = 0; i < 2 * n0; ++i) {
        r[i] ^= z0[i];
    }
    for (std::size_t i = 0; i < 2 * n1; ++i) {
        r[2 * m + i] ^= z2[i];
    }
    for (std::size_t i = 0; i < 2 * n1; ++i) {
        const std::uint64_t z0i = (i < 2 * n0) ? z0[i] : 0;
        const std::uint64_t z2i = (i < 2 * n1) ? z2[i] : 0;
        r[m + i] ^= zmid[i] ^ z0i ^ z2i;
    }
}

void reduce_product(vec& out, const vec& product, const params& p) {
    const std::size_t words = p.n_words;
    const std::uint32_t shift = p.n & 63u;
    if (shift == 0) {
        for (std::size_t i = 0; i < words; ++i) {
            out[i] = product[i] ^ product[i + words];
        }
        out[words - 1] &= last_word_mask(p.n);
        return;
    }
    for (std::size_t i = 0; i < words; ++i) {
        const std::uint64_t low = product[i + words - 1] >> shift;
        const std::uint64_t carry = product[i + words] << (64 - shift);
        out[i] = product[i] ^ low ^ carry;
    }
    out[words - 1] &= last_word_mask(p.n);
}

void vect_mul(vec& out, const vec& a, const vec& b, const params& p) {
    vec product(2 * p.n_words, 0);
    vec scratch(32 * p.n_words + 64, 0);
    karatsuba_mul(product.data(), a.data(), b.data(), p.n_words, scratch.data());
    reduce_product(out, product, p);
}

// ---------------------------------------------------------------- hashing

void hash_i(std::uint8_t* output, const std::uint8_t* seed) {
    sha3_512 hasher;
    hasher.update(as_bytes(seed, 32));
    const std::uint8_t domain = 2;
    hasher.update(as_bytes(&domain, 1));
    const auto digest = hasher.finish();
    std::memcpy(output, digest.data(), digest.size());
}

void hash_h(std::uint8_t* output, const std::uint8_t* public_key, std::size_t length) {
    sha3_256 hasher;
    hasher.update(as_bytes(public_key, length));
    const std::uint8_t domain = 1;
    hasher.update(as_bytes(&domain, 1));
    const auto digest = hasher.finish();
    std::memcpy(output, digest.data(), digest.size());
}

void hash_g(std::uint8_t* output, const std::uint8_t* hashed_key, const std::uint8_t* message,
            std::size_t message_length, const std::uint8_t* salt) {
    sha3_512 hasher;
    hasher.update(as_bytes(hashed_key, 32));
    hasher.update(as_bytes(message, message_length));
    hasher.update(as_bytes(salt, 16));
    const std::uint8_t domain = 0;
    hasher.update(as_bytes(&domain, 1));
    const auto digest = hasher.finish();
    std::memcpy(output, digest.data(), digest.size());
}

void hash_j(std::uint8_t* output, const std::uint8_t* hashed_key, const std::uint8_t* sigma,
            std::size_t sigma_length, const vec& u, const vec& v, const std::uint8_t* salt,
            const params& p) {
    sha3_256 hasher;
    hasher.update(as_bytes(hashed_key, 32));
    hasher.update(as_bytes(sigma, sigma_length));

    std::vector<std::uint8_t> u_bytes(p.n_bytes);
    to_bytes(u_bytes.data(), u, p.n_bytes);
    hasher.update(as_bytes(u_bytes.data(), u_bytes.size()));

    std::vector<std::uint8_t> v_bytes(p.n1n2_bytes);
    to_bytes(v_bytes.data(), v, p.n1n2_bytes);
    hasher.update(as_bytes(v_bytes.data(), v_bytes.size()));

    hasher.update(as_bytes(salt, 16));
    const std::uint8_t domain = 3;
    hasher.update(as_bytes(&domain, 1));
    const auto digest = hasher.finish();
    std::memcpy(output, digest.data(), digest.size());
}

// ---------------------------------------------------------------- HQC-PKE

struct pke_keys {
    std::vector<std::uint8_t> ek;
    std::vector<std::uint8_t> dk;
};

void pke_keygen(const std::uint8_t* seed, pke_keys& keys, const params& p) {
    std::uint8_t keypair_seed[64] = {0};
    hash_i(keypair_seed, seed);
    const std::uint8_t* seed_dk = keypair_seed;
    const std::uint8_t* seed_ek = keypair_seed + 32;

    vec x(p.n_words, 0);
    vec y(p.n_words, 0);
    vec h(p.n_words, 0);
    vec s(p.n_words, 0);

    {
        shake256 xof;
        xof.update(as_bytes(seed_dk, 32));
        sample_fixed_weight1(xof, y, p.omega, p);
        sample_fixed_weight1(xof, x, p.omega, p);
    }
    {
        shake256 xof;
        xof.update(as_bytes(seed_ek, 32));
        set_random(xof, h, p);
    }

    vect_mul(s, y, h, p);
    vect_add(s, x, s, p.n_words);

    keys.ek.assign(p.public_key_bytes, 0);
    std::memcpy(keys.ek.data(), seed_ek, 32);
    to_bytes(keys.ek.data() + 32, s, p.n_bytes);
    keys.dk.assign(seed_dk, seed_dk + 32);

    detail::secure_clear(keypair_seed, sizeof(keypair_seed));
    detail::secure_clear(x.data(), x.size() * sizeof(std::uint64_t));
    detail::secure_clear(y.data(), y.size() * sizeof(std::uint64_t));
}

void pke_encrypt(vec& u, vec& v, const std::uint8_t* ek, const std::uint8_t* message,
                 const std::uint8_t* theta, const params& p) {
    vec h(p.n_words, 0);
    vec s(p.n_words, 0);
    {
        shake256 xof;
        xof.update(as_bytes(ek, 32));
        set_random(xof, h, p);
    }
    from_bytes(s, ek + 32, p.n_bytes);

    vec r2(p.n_words, 0);
    vec e(p.n_words, 0);
    vec r1(p.n_words, 0);
    {
        shake256 xof;
        xof.update(as_bytes(theta, 32));
        sample_fixed_weight2(xof, r2, p.omega_r, p);
        sample_fixed_weight2(xof, e, p.omega_e, p);
        sample_fixed_weight2(xof, r1, p.omega_r, p);
    }

    vect_mul(u, r2, h, p);
    vect_add(u, r1, u, p.n_words);

    code_encode(v, message, p);

    vec tmp(p.n_words, 0);
    vect_mul(tmp, r2, s, p);
    vect_add(tmp, e, tmp, p.n_words);
    vect_truncate(tmp, p);
    for (std::size_t i = 0; i < p.n1n2_words; ++i) {
        v[i] ^= tmp[i];
    }

    detail::secure_clear(r1.data(), r1.size() * sizeof(std::uint64_t));
    detail::secure_clear(r2.data(), r2.size() * sizeof(std::uint64_t));
    detail::secure_clear(e.data(), e.size() * sizeof(std::uint64_t));
}

void pke_decrypt(std::uint8_t* message, const std::uint8_t* dk, const vec& u, const vec& v,
                 const params& p) {
    vec y(p.n_words, 0);
    {
        shake256 xof;
        xof.update(as_bytes(dk, 32));
        sample_fixed_weight1(xof, y, p.omega, p);
    }

    vec tmp1(p.n_words, 0);
    vect_mul(tmp1, y, u, p);
    vect_truncate(tmp1, p);

    vec tmp2(p.n1n2_words, 0);
    for (std::size_t i = 0; i < p.n1n2_words; ++i) {
        tmp2[i] = v[i] ^ tmp1[i];
    }
    code_decode(message, tmp2, p);

    detail::secure_clear(y.data(), y.size() * sizeof(std::uint64_t));
    detail::secure_clear(tmp1.data(), tmp1.size() * sizeof(std::uint64_t));
    detail::secure_clear(tmp2.data(), tmp2.size() * sizeof(std::uint64_t));
}

// ---------------------------------------------------------------- KEM glue

void derive_seed_pke(const std::uint8_t* seed_kem, std::uint8_t* seed_pke,
                     const params& p) {
    shake256 xof;
    xof.update(as_bytes(seed_kem, 32));
    const std::uint8_t domain = static_cast<std::uint8_t>(p.k);
    xof.update(as_bytes(&domain, 1));
    xof.squeeze(as_mut_bytes(seed_pke, 32));
}

}  // namespace

// ---------------------------------------------------------------- public API

hqc_sizes hqc_sizes_for(hqc_parameter_set set) noexcept {
    const params p = make_params(set);
    return hqc_sizes{32, p.public_key_bytes, 32, p.ciphertext_bytes, 32, p.k};
}

hqc_keypair hqc_keygen(hqc_parameter_set set, std::span<const std::uint8_t> seed) {
    if (seed.size() != 32) {
        throw std::invalid_argument("hqc_keygen: seed must be 32 bytes");
    }
    const params p = make_params(set);

    std::uint8_t seed_pke[32] = {0};
    derive_seed_pke(seed.data(), seed_pke, p);

    pke_keys keys;
    pke_keygen(seed_pke, keys, p);

    hqc_keypair output;
    output.public_key = std::move(keys.ek);
    output.secret_key.assign(seed.begin(), seed.end());

    detail::secure_clear(seed_pke, sizeof(seed_pke));
    return output;
}

hqc_encapsulation hqc_encapsulate(hqc_parameter_set set,
                                  std::span<const std::uint8_t> public_key,
                                  std::span<const std::uint8_t> message,
                                  std::span<const std::uint8_t> salt) {
    const params p = make_params(set);
    if (public_key.size() != p.public_key_bytes) {
        throw std::invalid_argument("hqc_encapsulate: invalid public key length");
    }
    if (message.size() != p.k) {
        throw std::invalid_argument("hqc_encapsulate: invalid message length");
    }
    if (salt.size() != 16) {
        throw std::invalid_argument("hqc_encapsulate: salt must be 16 bytes");
    }

    std::uint8_t hashed_key[32] = {0};
    hash_h(hashed_key, public_key.data(), public_key.size());

    std::uint8_t key_theta[64] = {0};
    hash_g(key_theta, hashed_key, message.data(), message.size(), salt.data());

    vec u(p.n_words, 0);
    vec v(p.n1n2_words, 0);
    pke_encrypt(u, v, public_key.data(), message.data(), key_theta + 32, p);

    hqc_encapsulation output;
    output.ciphertext.assign(p.ciphertext_bytes, 0);
    to_bytes(output.ciphertext.data(), u, p.n_bytes);
    to_bytes(output.ciphertext.data() + p.n_bytes, v, p.n1n2_bytes);
    std::memcpy(output.ciphertext.data() + p.n_bytes + p.n1n2_bytes, salt.data(), 16);
    output.shared_secret.assign(key_theta, key_theta + 32);

    detail::secure_clear(key_theta, sizeof(key_theta));
    return output;
}

std::vector<std::uint8_t> hqc_decapsulate(hqc_parameter_set set,
                                          std::span<const std::uint8_t> secret_key,
                                          std::span<const std::uint8_t> ciphertext) {
    const params p = make_params(set);
    if (secret_key.size() != 32) {
        throw std::invalid_argument("hqc_decapsulate: secret key must be 32 bytes");
    }
    if (ciphertext.size() != p.ciphertext_bytes) {
        throw std::invalid_argument("hqc_decapsulate: invalid ciphertext length");
    }

    std::uint8_t seed_pke[32] = {0};
    std::uint8_t sigma[32] = {0};
    {
        shake256 xof;
        xof.update(secret_key);
        const std::uint8_t domain = static_cast<std::uint8_t>(p.k);
        xof.update(as_bytes(&domain, 1));
        xof.squeeze(as_mut_bytes(seed_pke, 32));
        xof.squeeze(as_mut_bytes(sigma, p.k));
    }

    pke_keys keys;
    pke_keygen(seed_pke, keys, p);

    const std::uint8_t* ct = ciphertext.data();
    const std::uint8_t* salt = ct + p.n_bytes + p.n1n2_bytes;

    vec u(p.n_words, 0);
    vec v(p.n1n2_words, 0);
    from_bytes(u, ct, p.n_bytes);
    from_bytes(v, ct + p.n_bytes, p.n1n2_bytes);

    std::uint8_t message_prime[32] = {0};
    pke_decrypt(message_prime, keys.dk.data(), u, v, p);

    std::uint8_t hashed_key[32] = {0};
    hash_h(hashed_key, keys.ek.data(), keys.ek.size());

    std::uint8_t key_theta_prime[64] = {0};
    hash_g(key_theta_prime, hashed_key, message_prime, p.k, salt);

    vec u_prime(p.n_words, 0);
    vec v_prime(p.n1n2_words, 0);
    pke_encrypt(u_prime, v_prime, keys.ek.data(), message_prime, key_theta_prime + 32, p);

    std::vector<std::uint8_t> u_bytes(p.n_bytes);
    std::vector<std::uint8_t> v_bytes(p.n1n2_bytes);
    std::vector<std::uint8_t> u_prime_bytes(p.n_bytes);
    std::vector<std::uint8_t> v_prime_bytes(p.n1n2_bytes);
    to_bytes(u_bytes.data(), u, p.n_bytes);
    to_bytes(v_bytes.data(), v, p.n1n2_bytes);
    to_bytes(u_prime_bytes.data(), u_prime, p.n_bytes);
    to_bytes(v_prime_bytes.data(), v_prime, p.n1n2_bytes);

    const bool matches =
        std::equal(u_bytes.begin(), u_bytes.end(), u_prime_bytes.begin()) &&
        std::equal(v_bytes.begin(), v_bytes.end(), v_prime_bytes.begin());

    std::uint8_t rejection_key[32] = {0};
    hash_j(rejection_key, hashed_key, sigma, p.k, u, v, salt, p);

    const std::uint8_t mask = matches ? 0xFF : 0x00;
    std::vector<std::uint8_t> shared_secret(32);
    for (std::size_t i = 0; i < 32; ++i) {
        shared_secret[i] = static_cast<std::uint8_t>(
            (key_theta_prime[i] & mask) | (rejection_key[i] & static_cast<std::uint8_t>(~mask)));
    }

    detail::secure_clear(seed_pke, sizeof(seed_pke));
    detail::secure_clear(sigma, sizeof(sigma));
    detail::secure_clear(message_prime, sizeof(message_prime));
    detail::secure_clear(key_theta_prime, sizeof(key_theta_prime));
    detail::secure_clear(rejection_key, sizeof(rejection_key));
    return shared_secret;
}

}  // namespace crypto_static_lib
