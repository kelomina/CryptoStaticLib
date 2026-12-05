#include <crypto_static_lib/cmce.h>

#include <crypto_static_lib/sha3.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace crypto_static_lib {
namespace {

// ---------------------------------------------------------------------------
// Parameters (NIST round-4 Classic McEliece, 2022-10-23 reference code).
// ---------------------------------------------------------------------------

struct cmce_params {
    int m;                   // GFBITS
    int t;                   // SYS_T
    int n;                   // SYS_N
    std::size_t cond_bytes;  // (1 << (m-4)) * (2m-1)
    std::size_t irr_bytes;   // 2t
    std::size_t pk_rows;     // m * t
    std::size_t pk_row_bytes;// ceil((n - m*t) / 8)
    std::size_t synd_bytes;  // ceil(m*t / 8)
    std::size_t n_bytes;     // n / 8
    bool fast_keygen;
};

cmce_params make_params(cmce_parameter_set set) {
    cmce_params p{};
    switch (set) {
        case cmce_parameter_set::mceliece348864:
        case cmce_parameter_set::mceliece348864f:
            p.m = 12;
            p.t = 64;
            p.n = 3488;
            break;
        case cmce_parameter_set::mceliece460896:
        case cmce_parameter_set::mceliece460896f:
            p.m = 13;
            p.t = 96;
            p.n = 4608;
            break;
        case cmce_parameter_set::mceliece6688128:
        case cmce_parameter_set::mceliece6688128f:
            p.m = 13;
            p.t = 128;
            p.n = 6688;
            break;
        case cmce_parameter_set::mceliece6960119:
        case cmce_parameter_set::mceliece6960119f:
            p.m = 13;
            p.t = 119;
            p.n = 6960;
            break;
        case cmce_parameter_set::mceliece8192128:
        case cmce_parameter_set::mceliece8192128f:
            p.m = 13;
            p.t = 128;
            p.n = 8192;
            break;
    }
    p.fast_keygen = (set == cmce_parameter_set::mceliece348864f ||
                     set == cmce_parameter_set::mceliece460896f ||
                     set == cmce_parameter_set::mceliece6688128f ||
                     set == cmce_parameter_set::mceliece6960119f ||
                     set == cmce_parameter_set::mceliece8192128f);
    p.cond_bytes = static_cast<std::size_t>((1 << (p.m - 4)) * (2 * p.m - 1));
    p.irr_bytes = static_cast<std::size_t>(2 * p.t);
    p.pk_rows = static_cast<std::size_t>(p.m) * p.t;
    p.pk_row_bytes = (static_cast<std::size_t>(p.n) - p.pk_rows + 7) / 8;
    p.synd_bytes = (p.pk_rows + 7) / 8;
    p.n_bytes = static_cast<std::size_t>(p.n) / 8;
    return p;
}

// ---------------------------------------------------------------------------
// Little-endian helpers.
// ---------------------------------------------------------------------------

std::uint16_t load_gf(const std::uint8_t* src, std::uint32_t mask) {
    return static_cast<std::uint16_t>((src[0] | (static_cast<std::uint32_t>(src[1]) << 8)) & mask);
}

void store_gf(std::uint8_t* dst, std::uint16_t a) {
    dst[0] = static_cast<std::uint8_t>(a & 0xFF);
    dst[1] = static_cast<std::uint8_t>(a >> 8);
}

std::uint32_t load4(const std::uint8_t* in) {
    return static_cast<std::uint32_t>(in[0]) | (static_cast<std::uint32_t>(in[1]) << 8) |
           (static_cast<std::uint32_t>(in[2]) << 16) | (static_cast<std::uint32_t>(in[3]) << 24);
}

std::uint64_t load8(const std::uint8_t* in) {
    std::uint64_t out = 0;
    for (int i = 7; i >= 0; --i) {
        out = (out << 8) | in[i];
    }
    return out;
}

void store8(std::uint8_t* out, std::uint64_t in) {
    for (int i = 0; i < 8; ++i) {
        out[i] = static_cast<std::uint8_t>((in >> (8 * i)) & 0xFF);
    }
}

std::uint16_t bitrev(std::uint16_t a, int bits) {
    std::uint16_t r = 0;
    for (int i = 0; i < bits; ++i) {
        r = static_cast<std::uint16_t>((r << 1) | (a & 1));
        a = static_cast<std::uint16_t>(a >> 1);
    }
    return r;
}

// dst ^= src & mask, where mask is either 0x00 or 0xFF.
void row_xor(std::uint8_t* dst, const std::uint8_t* src, std::size_t n_bytes, std::uint8_t mask) {
    if (mask == 0) {
        return;
    }
    std::size_t i = 0;
    for (; i + 8 <= n_bytes; i += 8) {
        std::uint64_t a = 0;
        std::uint64_t b = 0;
        std::memcpy(&a, dst + i, 8);
        std::memcpy(&b, src + i, 8);
        a ^= b;
        std::memcpy(dst + i, &a, 8);
    }
    for (; i < n_bytes; ++i) {
        dst[i] ^= static_cast<std::uint8_t>(src[i] & mask);
    }
}

// ---------------------------------------------------------------------------
// GF(2^m) arithmetic. m = 12 with modulus x^12 + x^3 + 1.
// ---------------------------------------------------------------------------

struct gf_field {
    int m;
    std::uint32_t mask;
    std::uint32_t poly;

    std::uint16_t mul(std::uint16_t a, std::uint16_t b) const {
        std::uint32_t z = 0;
        for (int i = 0; i < m; ++i) {
            if ((b >> i) & 1) {
                z ^= static_cast<std::uint32_t>(a) << i;
            }
        }
        for (int bit = 2 * m - 2; bit >= m; --bit) {
            if ((z >> bit) & 1) {
                z ^= poly << (bit - m);
            }
        }
        return static_cast<std::uint16_t>(z & mask);
    }

    std::uint16_t sq(std::uint16_t a) const { return mul(a, a); }

    std::uint16_t inv(std::uint16_t a) const {
        std::uint32_t e = mask - 1;  // 2^m - 2
        std::uint16_t r = 1;
        std::uint16_t b = a;
        while (e != 0) {
            if (e & 1) {
                r = mul(r, b);
            }
            b = mul(b, b);
            e >>= 1;
        }
        return r;
    }

    std::uint16_t frac(std::uint16_t den, std::uint16_t num) const { return mul(inv(den), num); }

    bool is_zero(std::uint16_t a) const { return a == 0; }
};

// ---------------------------------------------------------------------------
// Sorting networks from the reference implementation (bit-exact ports).
// ---------------------------------------------------------------------------

void uint64_minmax(std::uint64_t& a, std::uint64_t& b) {
    std::uint64_t c = b - a;
    c >>= 63;
    c = 0 - c;
    c &= a ^ b;
    a ^= c;
    b ^= c;
}

void uint64_sort(std::uint64_t* x, std::size_t n) {
    if (n < 2) {
        return;
    }
    std::uint64_t top = 1;
    while (top < n - top) {
        top += top;
    }
    for (std::uint64_t p = top; p > 0; p >>= 1) {
        for (std::uint64_t i = 0; i < n - p; ++i) {
            if ((i & p) == 0) {
                uint64_minmax(x[i], x[i + p]);
            }
        }
        std::uint64_t i = 0;
        for (std::uint64_t q = top; q > p; q >>= 1) {
            for (; i < n - q; ++i) {
                if ((i & p) == 0) {
                    std::uint64_t a = x[i + p];
                    for (std::uint64_t r = q; r > p; r >>= 1) {
                        uint64_minmax(a, x[i + r]);
                    }
                    x[i + p] = a;
                }
            }
        }
    }
}

void int32_minmax(std::int32_t& a, std::int32_t& b) {
    std::uint32_t ua = static_cast<std::uint32_t>(a);
    std::uint32_t ub = static_cast<std::uint32_t>(b);
    std::uint32_t ab = ub ^ ua;
    std::uint32_t c = ub - ua;
    c ^= ab & (c ^ ub);
    c = (c >> 31) ? 0xFFFFFFFFu : 0u;
    c &= ab;
    a = static_cast<std::int32_t>(ua ^ c);
    b = static_cast<std::int32_t>(ub ^ c);
}

void int32_sort(std::int32_t* x, std::size_t n) {
    if (n < 2) {
        return;
    }
    std::uint64_t top = 1;
    while (top < n - top) {
        top += top;
    }
    for (std::uint64_t p = top; p > 0; p >>= 1) {
        for (std::uint64_t i = 0; i < n - p; ++i) {
            if ((i & p) == 0) {
                int32_minmax(x[i], x[i + p]);
            }
        }
        std::uint64_t i = 0;
        for (std::uint64_t q = top; q > p; q >>= 1) {
            for (; i < n - q; ++i) {
                if ((i & p) == 0) {
                    std::int32_t a = x[i + p];
                    for (std::uint64_t r = q; r > p; r >>= 1) {
                        int32_minmax(a, x[i + r]);
                    }
                    x[i + p] = a;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Control bits (Nassimi-Sahni / Benes network), ported from controlbits.c.
// ---------------------------------------------------------------------------

std::int32_t as_i32(std::uint32_t v) { return static_cast<std::int32_t>(v); }

void cbrecursion(std::vector<std::uint8_t>& out, long long pos, long long step,
                 const std::vector<std::int16_t>& pi, long long w, long long n) {
    std::vector<std::int32_t> A(static_cast<std::size_t>(n));
    std::vector<std::int32_t> B(static_cast<std::size_t>(n));

    if (w == 1) {
        out[static_cast<std::size_t>(pos >> 3)] ^= static_cast<std::uint8_t>(
            static_cast<std::uint32_t>(pi[0]) << (pos & 7));
        return;
    }

    for (long long x = 0; x < n; ++x) {
        const std::uint32_t p0 = static_cast<std::uint32_t>(pi[x]);
        const std::uint32_t p1 = static_cast<std::uint32_t>(pi[x ^ 1]);
        A[x] = as_i32(((p0 ^ 1u) << 16) | p1);
    }
    int32_sort(A.data(), static_cast<std::size_t>(n));

    for (long long x = 0; x < n; ++x) {
        const std::int32_t Ax = A[x];
        const std::int32_t px = Ax & 0xffff;
        const std::int32_t cx = std::min(px, static_cast<std::int32_t>(x));
        B[x] = (px << 16) | cx;
    }

    for (long long x = 0; x < n; ++x) {
        A[x] = as_i32((static_cast<std::uint32_t>(A[x]) << 16) | static_cast<std::uint32_t>(x));
    }
    int32_sort(A.data(), static_cast<std::size_t>(n));

    for (long long x = 0; x < n; ++x) {
        A[x] = as_i32((static_cast<std::uint32_t>(A[x]) << 16) +
                      (static_cast<std::uint32_t>(B[x]) >> 16));
    }
    int32_sort(A.data(), static_cast<std::size_t>(n));

    if (w <= 10) {
        for (long long x = 0; x < n; ++x) {
            B[x] = as_i32(((static_cast<std::uint32_t>(A[x]) & 0xffffu) << 10) |
                          (static_cast<std::uint32_t>(B[x]) & 0x3ffu));
        }

        for (long long i = 1; i < w - 1; ++i) {
            for (long long x = 0; x < n; ++x) {
                A[x] = as_i32(((static_cast<std::uint32_t>(B[x]) & ~0x3ffu) << 6) |
                              static_cast<std::uint32_t>(x));
            }
            int32_sort(A.data(), static_cast<std::size_t>(n));

            for (long long x = 0; x < n; ++x) {
                A[x] = as_i32((static_cast<std::uint32_t>(A[x]) << 20) |
                              static_cast<std::uint32_t>(B[x]));
            }
            int32_sort(A.data(), static_cast<std::size_t>(n));

            for (long long x = 0; x < n; ++x) {
                const std::int32_t ppcpx = A[x] & 0xfffff;
                const std::int32_t ppcx = (A[x] & 0xffc00) | (B[x] & 0x3ff);
                B[x] = std::min(ppcx, ppcpx);
            }
        }

        for (long long x = 0; x < n; ++x) {
            B[x] &= 0x3ff;
        }
    } else {
        for (long long x = 0; x < n; ++x) {
            B[x] = as_i32((static_cast<std::uint32_t>(A[x]) << 16) |
                          (static_cast<std::uint32_t>(B[x]) & 0xffffu));
        }

        for (long long i = 1; i < w - 1; ++i) {
            for (long long x = 0; x < n; ++x) {
                A[x] = as_i32((static_cast<std::uint32_t>(B[x]) & ~0xffffu) |
                              static_cast<std::uint32_t>(x));
            }
            int32_sort(A.data(), static_cast<std::size_t>(n));

            for (long long x = 0; x < n; ++x) {
                A[x] = as_i32((static_cast<std::uint32_t>(A[x]) << 16) |
                              (static_cast<std::uint32_t>(B[x]) & 0xffffu));
            }

            if (i < w - 2) {
                for (long long x = 0; x < n; ++x) {
                    B[x] = as_i32((static_cast<std::uint32_t>(A[x]) & ~0xffffu) |
                                  (static_cast<std::uint32_t>(B[x]) >> 16));
                }
                int32_sort(B.data(), static_cast<std::size_t>(n));
                for (long long x = 0; x < n; ++x) {
                    B[x] = as_i32((static_cast<std::uint32_t>(B[x]) << 16) |
                                  (static_cast<std::uint32_t>(A[x]) & 0xffffu));
                }
            }

            int32_sort(A.data(), static_cast<std::size_t>(n));

            for (long long x = 0; x < n; ++x) {
                const std::int32_t cpx = (B[x] & ~0xffff) | (A[x] & 0xffff);
                B[x] = std::min(B[x], cpx);
            }
        }

        for (long long x = 0; x < n; ++x) {
            B[x] &= 0xffff;
        }
    }

    for (long long x = 0; x < n; ++x) {
        A[x] = as_i32((static_cast<std::uint32_t>(pi[x]) << 16) | static_cast<std::uint32_t>(x));
    }
    int32_sort(A.data(), static_cast<std::size_t>(n));

    for (long long j = 0; j < n / 2; ++j) {
        const long long x = 2 * j;
        const std::int32_t fj = B[x] & 1;
        const std::int32_t Fx = static_cast<std::int32_t>(x) + fj;
        const std::int32_t Fx1 = Fx ^ 1;

        out[static_cast<std::size_t>(pos >> 3)] ^=
            static_cast<std::uint8_t>(static_cast<std::uint32_t>(fj) << (pos & 7));
        pos += step;

        B[x] = as_i32((static_cast<std::uint32_t>(A[x]) << 16) | static_cast<std::uint32_t>(Fx));
        B[x + 1] = as_i32((static_cast<std::uint32_t>(A[x + 1]) << 16) |
                          static_cast<std::uint32_t>(Fx1));
    }

    int32_sort(B.data(), static_cast<std::size_t>(n));

    pos += (2 * w - 3) * step * (n / 2);

    for (long long k = 0; k < n / 2; ++k) {
        const long long y = 2 * k;
        const std::int32_t lk = B[y] & 1;
        const std::int32_t Ly = static_cast<std::int32_t>(y) + lk;
        const std::int32_t Ly1 = Ly ^ 1;

        out[static_cast<std::size_t>(pos >> 3)] ^=
            static_cast<std::uint8_t>(static_cast<std::uint32_t>(lk) << (pos & 7));
        pos += step;

        A[y] = as_i32((static_cast<std::uint32_t>(Ly) << 16) |
                      (static_cast<std::uint32_t>(B[y]) & 0xffffu));
        A[y + 1] = as_i32((static_cast<std::uint32_t>(Ly1) << 16) |
                          (static_cast<std::uint32_t>(B[y + 1]) & 0xffffu));
    }

    int32_sort(A.data(), static_cast<std::size_t>(n));

    pos -= (2 * w - 2) * step * (n / 2);

    std::vector<std::int16_t> q(static_cast<std::size_t>(n));
    for (long long j = 0; j < n / 2; ++j) {
        q[j] = static_cast<std::int16_t>((A[2 * j] & 0xffff) >> 1);
        q[j + n / 2] = static_cast<std::int16_t>((A[2 * j + 1] & 0xffff) >> 1);
    }

    std::vector<std::int16_t> q_lo(q.begin(), q.begin() + n / 2);
    std::vector<std::int16_t> q_hi(q.begin() + n / 2, q.end());

    cbrecursion(out, pos, step * 2, q_lo, w - 1, n / 2);
    cbrecursion(out, pos + step, step * 2, q_hi, w - 1, n / 2);
}

void controlbitsfrompermutation(std::vector<std::uint8_t>& out,
                                const std::vector<std::int16_t>& pi, int w, int n) {
    out.assign(static_cast<std::size_t>(((2 * w - 1) * n / 2 + 7) / 8), 0);
    cbrecursion(out, 0, 1, pi, w, n);
}

// One layer of the Benes network, as verified by controlbits.c.
void benes_layer(std::vector<std::uint16_t>& p, const std::uint8_t* cb, int s, std::size_t n) {
    const std::size_t stride = static_cast<std::size_t>(1) << s;
    std::size_t index = 0;
    for (std::size_t i = 0; i < n; i += stride * 2) {
        for (std::size_t j = 0; j < stride; ++j) {
            std::uint16_t d = static_cast<std::uint16_t>(p[i + j] ^ p[i + j + stride]);
            std::uint16_t m = static_cast<std::uint16_t>((cb[index >> 3] >> (index & 7)) & 1);
            m = static_cast<std::uint16_t>(0u - m);
            d = static_cast<std::uint16_t>(d & m);
            p[i + j] = static_cast<std::uint16_t>(p[i + j] ^ d);
            p[i + j + stride] = static_cast<std::uint16_t>(p[i + j + stride] ^ d);
            ++index;
        }
    }
}

// Rebuilds the Goppa support from the control bits.
void support_gen(std::vector<std::uint16_t>& support, const std::uint8_t* cond_bits,
                 const cmce_params& prm) {
    const std::size_t total = static_cast<std::size_t>(1) << prm.m;
    std::vector<std::uint16_t> p(total);
    for (std::size_t i = 0; i < total; ++i) {
        p[i] = bitrev(static_cast<std::uint16_t>(i), prm.m);
    }

    const std::uint8_t* ptr = cond_bits;
    const std::size_t layer_bytes = total / 16;  // n/2 bits per layer
    for (int i = 0; i < prm.m; ++i) {
        benes_layer(p, ptr, i, total);
        ptr += layer_bytes;
    }
    for (int i = prm.m - 2; i >= 0; --i) {
        benes_layer(p, ptr, i, total);
        ptr += layer_bytes;
    }

    for (int i = 0; i < prm.n; ++i) {
        support[static_cast<std::size_t>(i)] = p[static_cast<std::size_t>(i)];
    }
}

// ---------------------------------------------------------------------------
// Polynomial arithmetic.
// ---------------------------------------------------------------------------

// Product in GF(2^m)[x] modulo the parameter-set Goppa modulus:
//   t=64:  x^64  + x^3 + x + 2
//   t=96:  x^96  + x^10 + x^9 + x^6 + 1
//   t=119: x^119 + x^8 + 1
//   t=128: x^128 + x^7 + x^2 + x + 1
void poly_mul(std::vector<std::uint16_t>& out, const std::vector<std::uint16_t>& in0,
              const std::vector<std::uint16_t>& in1, const gf_field& gf, int t) {
    std::vector<std::uint16_t> prod(static_cast<std::size_t>(2 * t - 1), 0);
    for (int i = 0; i < t; ++i) {
        for (int j = 0; j < t; ++j) {
            prod[static_cast<std::size_t>(i + j)] ^= gf.mul(in0[static_cast<std::size_t>(i)],
                                                            in1[static_cast<std::size_t>(j)]);
        }
    }
    for (int i = 2 * t - 2; i >= t; --i) {
        const std::uint16_t v = prod[static_cast<std::size_t>(i)];
        switch (t) {
            case 64:
                prod[static_cast<std::size_t>(i - t + 3)] ^= v;
                prod[static_cast<std::size_t>(i - t + 1)] ^= v;
                prod[static_cast<std::size_t>(i - t)] ^= gf.mul(v, 2);
                break;
            case 96:
                prod[static_cast<std::size_t>(i - t + 10)] ^= v;
                prod[static_cast<std::size_t>(i - t + 9)] ^= v;
                prod[static_cast<std::size_t>(i - t + 6)] ^= v;
                prod[static_cast<std::size_t>(i - t)] ^= v;
                break;
            case 119:
                prod[static_cast<std::size_t>(i - t + 8)] ^= v;
                prod[static_cast<std::size_t>(i - t)] ^= v;
                break;
            default:  // t == 128
                prod[static_cast<std::size_t>(i - t + 7)] ^= v;
                prod[static_cast<std::size_t>(i - t + 2)] ^= v;
                prod[static_cast<std::size_t>(i - t + 1)] ^= v;
                prod[static_cast<std::size_t>(i - t)] ^= v;
                break;
        }
    }
    for (int i = 0; i < t; ++i) {
        out[static_cast<std::size_t>(i)] = prod[static_cast<std::size_t>(i)];
    }
}

// Evaluates the degree-t polynomial f at a.
std::uint16_t poly_eval(const std::uint16_t* f, std::uint16_t a, const gf_field& gf, int t) {
    std::uint16_t r = f[t];
    for (int i = t - 1; i >= 0; --i) {
        r = static_cast<std::uint16_t>(gf.mul(r, a) ^ f[i]);
    }
    return r;
}

void eval_vector(std::vector<std::uint16_t>& out, const std::uint16_t* f,
                 const std::vector<std::uint16_t>& L, const gf_field& gf, int t) {
    for (std::size_t i = 0; i < L.size(); ++i) {
        out[i] = poly_eval(f, L[i], gf, t);
    }
}

// ---------------------------------------------------------------------------
// Goppa polynomial generation (sk_gen.c).
// ---------------------------------------------------------------------------

int genpoly_gen(std::vector<std::uint16_t>& out, const std::vector<std::uint16_t>& f,
                const gf_field& gf, int t) {
    std::vector<std::vector<std::uint16_t>> mat(
        static_cast<std::size_t>(t + 1), std::vector<std::uint16_t>(static_cast<std::size_t>(t), 0));

    mat[0][0] = 1;
    for (int i = 1; i < t; ++i) {
        mat[0][static_cast<std::size_t>(i)] = 0;
    }
    for (int i = 0; i < t; ++i) {
        mat[1][static_cast<std::size_t>(i)] = f[static_cast<std::size_t>(i)];
    }
    for (int j = 2; j <= t; ++j) {
        poly_mul(mat[static_cast<std::size_t>(j)], mat[static_cast<std::size_t>(j - 1)], f, gf, t);
    }

    for (int j = 0; j < t; ++j) {
        for (int k = j + 1; k < t; ++k) {
            const std::uint16_t mask = gf.is_zero(mat[static_cast<std::size_t>(j)]
                                                    [static_cast<std::size_t>(j)])
                                           ? 0xFFFF
                                           : 0;
            for (int c = j; c < t + 1; ++c) {
                mat[static_cast<std::size_t>(c)][static_cast<std::size_t>(j)] ^=
                    static_cast<std::uint16_t>(
                        mat[static_cast<std::size_t>(c)][static_cast<std::size_t>(k)] & mask);
            }
        }

        if (gf.is_zero(mat[static_cast<std::size_t>(j)][static_cast<std::size_t>(j)])) {
            return -1;
        }

        const std::uint16_t inv = gf.inv(mat[static_cast<std::size_t>(j)][static_cast<std::size_t>(j)]);
        for (int c = j; c < t + 1; ++c) {
            mat[static_cast<std::size_t>(c)][static_cast<std::size_t>(j)] =
                gf.mul(mat[static_cast<std::size_t>(c)][static_cast<std::size_t>(j)], inv);
        }

        for (int k = 0; k < t; ++k) {
            if (k == j) {
                continue;
            }
            const std::uint16_t factor = mat[static_cast<std::size_t>(j)][static_cast<std::size_t>(k)];
            for (int c = j; c < t + 1; ++c) {
                mat[static_cast<std::size_t>(c)][static_cast<std::size_t>(k)] ^=
                    gf.mul(mat[static_cast<std::size_t>(c)][static_cast<std::size_t>(j)], factor);
            }
        }
    }

    for (int i = 0; i < t; ++i) {
        out[static_cast<std::size_t>(i)] = mat[static_cast<std::size_t>(t)][static_cast<std::size_t>(i)];
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Public-key generation (pk_gen.c).
// ---------------------------------------------------------------------------

int ctz64(std::uint64_t in) {
    int r = 0;
    while ((in & 1) == 0) {
        in >>= 1;
        ++r;
    }
    return r;
}

std::uint64_t same_mask64(std::uint16_t x, std::uint16_t y) {
    std::uint64_t mask = static_cast<std::uint64_t>(x ^ y);
    mask -= 1;
    mask >>= 63;
    return static_cast<std::uint64_t>(0 - mask);
}

int mov_columns(std::vector<std::uint8_t>& mat, std::size_t n_bytes, std::vector<std::int16_t>& pi,
                const cmce_params& prm, std::uint64_t& pivots) {
    const std::size_t row = prm.pk_rows - 32;
    const std::size_t block_idx = row / 8;
    const int tail = static_cast<int>(row % 8);

    std::uint64_t buf[32];
    std::uint64_t ctz_list[32];
    std::uint8_t tmp[9];

    for (std::size_t i = 0; i < 32; ++i) {
        const std::uint8_t* src = &mat[(row + i) * n_bytes + block_idx];
        if (tail == 0) {
            buf[i] = load8(src);
        } else {
            for (int j = 0; j < 9; ++j) {
                tmp[j] = src[j];
            }
            for (int j = 0; j < 8; ++j) {
                tmp[j] = static_cast<std::uint8_t>((tmp[j] >> tail) |
                                                   static_cast<std::uint8_t>(tmp[j + 1] << (8 - tail)));
            }
            buf[i] = load8(tmp);
        }
    }

    pivots = 0;
    for (std::size_t i = 0; i < 32; ++i) {
        std::uint64_t v = buf[i];
        for (std::size_t j = i + 1; j < 32; ++j) {
            v |= buf[j];
        }
        if (v == 0) {
            return -1;
        }
        const int s = ctz64(v);
        ctz_list[i] = static_cast<std::uint64_t>(s);
        pivots |= std::uint64_t{1} << static_cast<unsigned>(s);

        for (std::size_t j = i + 1; j < 32; ++j) {
            const std::uint64_t mask = (buf[i] >> static_cast<unsigned>(s)) & 1;
            buf[i] ^= buf[j] & (mask - 1);
        }
        for (std::size_t j = i + 1; j < 32; ++j) {
            const std::uint64_t bit = (buf[j] >> static_cast<unsigned>(s)) & 1;
            buf[j] ^= buf[i] & static_cast<std::uint64_t>(0 - bit);
        }
    }

    for (std::size_t j = 0; j < 32; ++j) {
        for (std::size_t k = j + 1; k < 64; ++k) {
            std::uint64_t d = static_cast<std::uint64_t>(
                pi[row + j] ^ pi[row + k]);
            d &= same_mask64(static_cast<std::uint16_t>(k), static_cast<std::uint16_t>(ctz_list[j]));
            pi[row + j] = static_cast<std::int16_t>(pi[row + j] ^ d);
            pi[row + k] = static_cast<std::int16_t>(pi[row + k] ^ d);
        }
    }

    for (std::size_t i = 0; i < prm.pk_rows; ++i) {
        std::uint8_t* dst = &mat[i * n_bytes + block_idx];
        std::uint64_t v;
        if (tail == 0) {
            v = load8(dst);
        } else {
            for (int k = 0; k < 9; ++k) {
                tmp[k] = dst[k];
            }
            for (int k = 0; k < 8; ++k) {
                tmp[k] = static_cast<std::uint8_t>((tmp[k] >> tail) |
                                                   static_cast<std::uint8_t>(tmp[k + 1] << (8 - tail)));
            }
            v = load8(tmp);
        }

        for (std::size_t j = 0; j < 32; ++j) {
            std::uint64_t d = v >> j;
            d ^= v >> static_cast<unsigned>(ctz_list[j]);
            d &= 1;
            v ^= d << static_cast<unsigned>(ctz_list[j]);
            v ^= d << j;
        }

        if (tail == 0) {
            store8(dst, v);
            continue;
        }

        store8(tmp, v);

        const int old_next = dst[8];
        dst[8] = static_cast<std::uint8_t>((old_next >> tail << tail) | (tmp[7] >> (8 - tail)));
        dst[0] = static_cast<std::uint8_t>((tmp[0] << tail) | ((dst[0] << (8 - tail)) >> (8 - tail)));
        for (int k = 7; k >= 1; --k) {
            dst[static_cast<std::size_t>(k)] = static_cast<std::uint8_t>(
                (tmp[k] << tail) | static_cast<std::uint8_t>(tmp[k - 1] >> (8 - tail)));
        }
    }

    return 0;
}

int pk_gen(std::vector<std::uint8_t>& pk, const std::uint8_t* sk_g,
           const std::vector<std::uint32_t>& perm, std::vector<std::int16_t>& pi,
           const cmce_params& prm, const gf_field& gf, std::uint64_t& pivots) {
    const int m = prm.m;
    const int t = prm.t;
    const int n = prm.n;
    const std::size_t n_bytes = prm.n_bytes;
    const std::size_t total = static_cast<std::size_t>(1) << m;

    std::vector<std::uint16_t> g(static_cast<std::size_t>(t) + 1, 0);
    g[static_cast<std::size_t>(t)] = 1;
    for (int i = 0; i < t; ++i) {
        g[static_cast<std::size_t>(i)] =
            load_gf(sk_g + static_cast<std::size_t>(2 * i), gf.mask);
    }

    std::vector<std::uint64_t> buf(total);
    for (std::size_t i = 0; i < total; ++i) {
        buf[i] = static_cast<std::uint64_t>(perm[i]) << 31;
        buf[i] |= i;
    }
    uint64_sort(buf.data(), total);

    for (std::size_t i = 1; i < total; ++i) {
        if ((buf[i - 1] >> 31) == (buf[i] >> 31)) {
            return -1;
        }
    }

    for (std::size_t i = 0; i < total; ++i) {
        pi[i] = static_cast<std::int16_t>(buf[i] & static_cast<std::uint64_t>(gf.mask));
    }

    std::vector<std::uint16_t> L(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) {
        L[static_cast<std::size_t>(i)] = bitrev(static_cast<std::uint16_t>(pi[static_cast<std::size_t>(i)]), m);
    }

    std::vector<std::uint16_t> inv(static_cast<std::size_t>(n));
    eval_vector(inv, g.data(), L, gf, t);
    for (std::size_t i = 0; i < inv.size(); ++i) {
        inv[i] = gf.inv(inv[i]);
    }

    std::vector<std::uint8_t> mat(prm.pk_rows * n_bytes, 0);

    for (int i = 0; i < t; ++i) {
        for (int j = 0; j < n; j += 8) {
            for (int k = 0; k < m; ++k) {
                std::uint8_t b = static_cast<std::uint8_t>((inv[static_cast<std::size_t>(j + 7)] >> k) & 1);
                b = static_cast<std::uint8_t>(b << 1);
                b |= static_cast<std::uint8_t>((inv[static_cast<std::size_t>(j + 6)] >> k) & 1);
                b = static_cast<std::uint8_t>(b << 1);
                b |= static_cast<std::uint8_t>((inv[static_cast<std::size_t>(j + 5)] >> k) & 1);
                b = static_cast<std::uint8_t>(b << 1);
                b |= static_cast<std::uint8_t>((inv[static_cast<std::size_t>(j + 4)] >> k) & 1);
                b = static_cast<std::uint8_t>(b << 1);
                b |= static_cast<std::uint8_t>((inv[static_cast<std::size_t>(j + 3)] >> k) & 1);
                b = static_cast<std::uint8_t>(b << 1);
                b |= static_cast<std::uint8_t>((inv[static_cast<std::size_t>(j + 2)] >> k) & 1);
                b = static_cast<std::uint8_t>(b << 1);
                b |= static_cast<std::uint8_t>((inv[static_cast<std::size_t>(j + 1)] >> k) & 1);
                b = static_cast<std::uint8_t>(b << 1);
                b |= static_cast<std::uint8_t>((inv[static_cast<std::size_t>(j + 0)] >> k) & 1);

                mat[(static_cast<std::size_t>(i) * static_cast<std::size_t>(m) +
                     static_cast<std::size_t>(k)) *
                        n_bytes +
                    static_cast<std::size_t>(j) / 8] = b;
            }
        }
        for (int j = 0; j < n; ++j) {
            inv[static_cast<std::size_t>(j)] =
                gf.mul(inv[static_cast<std::size_t>(j)], L[static_cast<std::size_t>(j)]);
        }
    }

    for (std::size_t i = 0; i < (prm.pk_rows + 7) / 8; ++i) {
        for (std::size_t j = 0; j < 8; ++j) {
            const std::size_t row = i * 8 + j;
            if (row >= prm.pk_rows) {
                break;
            }

            if (prm.fast_keygen && row == prm.pk_rows - 32) {
                if (mov_columns(mat, n_bytes, pi, prm, pivots) != 0) {
                    return -1;
                }
            }

            for (std::size_t k = row + 1; k < prm.pk_rows; ++k) {
                std::uint8_t mask = static_cast<std::uint8_t>(mat[row * n_bytes + i] ^
                                                              mat[k * n_bytes + i]);
                mask = static_cast<std::uint8_t>(mask >> j);
                mask &= 1;
                mask = static_cast<std::uint8_t>(0u - mask);
                row_xor(mat.data() + row * n_bytes, mat.data() + k * n_bytes, n_bytes, mask);
            }

            if (((mat[row * n_bytes + i] >> j) & 1) == 0) {
                return -1;
            }

            for (std::size_t k = 0; k < prm.pk_rows; ++k) {
                if (k == row) {
                    continue;
                }
                std::uint8_t mask = static_cast<std::uint8_t>(mat[k * n_bytes + i] >> j);
                mask &= 1;
                mask = static_cast<std::uint8_t>(0u - mask);
                row_xor(mat.data() + k * n_bytes, mat.data() + row * n_bytes, n_bytes, mask);
            }
        }
    }

    const std::size_t tail = prm.pk_rows % 8;
    for (std::size_t i = 0; i < prm.pk_rows; ++i) {
        std::uint8_t* dst = pk.data() + i * prm.pk_row_bytes;
        const std::uint8_t* src = mat.data() + i * n_bytes;
        if (tail == 0) {
            std::memcpy(dst, src + prm.pk_rows / 8, prm.pk_row_bytes);
            continue;
        }
        std::size_t j = (prm.pk_rows - 1) / 8;
        for (; j + 1 < n_bytes; ++j) {
            *dst++ = static_cast<std::uint8_t>((src[j] >> tail) |
                                               static_cast<std::uint8_t>(src[j + 1] << (8 - tail)));
        }
        *dst++ = static_cast<std::uint8_t>(src[j] >> tail);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Decoding (synd.c / bm.c / decrypt.c).
// ---------------------------------------------------------------------------

void synd(std::vector<std::uint16_t>& out, const std::uint16_t* f,
          const std::vector<std::uint16_t>& L, const std::vector<std::uint8_t>& r,
          const gf_field& gf, const cmce_params& prm) {
    const int t = prm.t;
    std::fill(out.begin(), out.end(), std::uint16_t{0});

    for (int i = 0; i < prm.n; ++i) {
        const std::uint16_t c = static_cast<std::uint16_t>(
            (r[static_cast<std::size_t>(i) / 8] >> (i % 8)) & 1);

        const std::uint16_t e = poly_eval(f, L[static_cast<std::size_t>(i)], gf, t);
        std::uint16_t e_inv = gf.inv(gf.mul(e, e));

        for (int j = 0; j < 2 * t; ++j) {
            out[static_cast<std::size_t>(j)] =
                static_cast<std::uint16_t>(out[static_cast<std::size_t>(j)] ^ gf.mul(e_inv, c));
            e_inv = gf.mul(e_inv, L[static_cast<std::size_t>(i)]);
        }
    }
}

void bm(std::vector<std::uint16_t>& out, const std::vector<std::uint16_t>& s,
        const gf_field& gf, int t) {
    std::uint16_t N = 0;
    std::uint16_t L = 0;
    std::uint16_t mle;
    std::uint16_t mne;

    std::vector<std::uint16_t> T(static_cast<std::size_t>(t) + 1, 0);
    std::vector<std::uint16_t> C(static_cast<std::size_t>(t) + 1, 0);
    std::vector<std::uint16_t> B(static_cast<std::size_t>(t) + 1, 0);

    std::uint16_t b = 1;
    std::uint16_t d;
    std::uint16_t f;

    B[1] = 1;
    C[0] = 1;

    for (N = 0; N < 2 * t; ++N) {
        d = 0;
        const int limit = std::min<int>(N, t);
        for (int i = 0; i <= limit; ++i) {
            d = static_cast<std::uint16_t>(d ^ gf.mul(C[static_cast<std::size_t>(i)],
                                                      s[static_cast<std::size_t>(N - i)]));
        }

        mne = d;
        mne = static_cast<std::uint16_t>(mne - 1);
        mne = static_cast<std::uint16_t>(mne >> 15);
        mne = static_cast<std::uint16_t>(mne - 1);
        mle = N;
        mle = static_cast<std::uint16_t>(mle - 2 * L);
        mle = static_cast<std::uint16_t>(mle >> 15);
        mle = static_cast<std::uint16_t>(mle - 1);
        mle = static_cast<std::uint16_t>(mle & mne);

        for (int i = 0; i <= t; ++i) {
            T[static_cast<std::size_t>(i)] = C[static_cast<std::size_t>(i)];
        }

        f = gf.frac(b, d);

        for (int i = 0; i <= t; ++i) {
            C[static_cast<std::size_t>(i)] ^= static_cast<std::uint16_t>(
                gf.mul(f, B[static_cast<std::size_t>(i)]) & mne);
        }

        L = static_cast<std::uint16_t>((L & ~mle) | ((N + 1 - L) & mle));

        for (int i = 0; i <= t; ++i) {
            B[static_cast<std::size_t>(i)] = static_cast<std::uint16_t>(
                (B[static_cast<std::size_t>(i)] & ~mle) | (T[static_cast<std::size_t>(i)] & mle));
        }

        b = static_cast<std::uint16_t>((b & ~mle) | (d & mle));

        for (int i = t; i >= 1; --i) {
            B[static_cast<std::size_t>(i)] = B[static_cast<std::size_t>(i - 1)];
        }
        B[0] = 0;
    }

    for (int i = 0; i <= t; ++i) {
        out[static_cast<std::size_t>(i)] = C[static_cast<std::size_t>(t - i)];
    }
}

int decrypt(std::vector<std::uint8_t>& e, const std::uint8_t* sk_g,
            const std::uint8_t* cond_bits, const std::uint8_t* ct,
            const cmce_params& prm, const gf_field& gf) {
    const int t = prm.t;

    std::vector<std::uint16_t> g(static_cast<std::size_t>(t) + 1, 0);
    for (int i = 0; i < t; ++i) {
        g[static_cast<std::size_t>(i)] = load_gf(sk_g + static_cast<std::size_t>(2 * i), gf.mask);
    }
    g[static_cast<std::size_t>(t)] = 1;

    std::vector<std::uint16_t> L(static_cast<std::size_t>(prm.n));
    support_gen(L, cond_bits, prm);

    std::vector<std::uint8_t> r(prm.n_bytes, 0);
    for (std::size_t i = 0; i < prm.synd_bytes; ++i) {
        r[i] = ct[i];
    }

    std::vector<std::uint16_t> s(static_cast<std::size_t>(2 * t));
    synd(s, g.data(), L, r, gf, prm);

    std::vector<std::uint16_t> locator(static_cast<std::size_t>(t) + 1);
    bm(locator, s, gf, t);

    std::vector<std::uint16_t> images(static_cast<std::size_t>(prm.n));
    eval_vector(images, locator.data(), L, gf, t);

    std::fill(e.begin(), e.end(), std::uint8_t{0});
    int w = 0;
    for (int i = 0; i < prm.n; ++i) {
        const std::uint16_t bit = gf.is_zero(images[static_cast<std::size_t>(i)]) ? 1 : 0;
        e[static_cast<std::size_t>(i) / 8] |= static_cast<std::uint8_t>(bit << (i % 8));
        w += bit;
    }

    std::vector<std::uint16_t> s_cmp(static_cast<std::size_t>(2 * t));
    synd(s_cmp, g.data(), L, e, gf, prm);

    std::uint16_t check = static_cast<std::uint16_t>(w);
    check = static_cast<std::uint16_t>(check ^ t);
    for (int i = 0; i < 2 * t; ++i) {
        check = static_cast<std::uint16_t>(check | (s[static_cast<std::size_t>(i)] ^
                                                    s_cmp[static_cast<std::size_t>(i)]));
    }
    check = static_cast<std::uint16_t>(check - 1);
    check = static_cast<std::uint16_t>(check >> 15);
    return check ^ 1;
}

// ---------------------------------------------------------------------------
// KEM glue.
// ---------------------------------------------------------------------------

gf_field field_for(const cmce_params& prm) {
    gf_field gf{};
    gf.m = prm.m;
    gf.mask = (std::uint32_t{1} << prm.m) - 1;
    gf.poly = (prm.m == 12) ? 0x1009u : 0x201Bu;  // x^12+x^3+1 / x^13+x^4+x^3+x+1
    return gf;
}

void gen_e(std::vector<std::uint8_t>& e, shake256& stream, const cmce_params& prm,
           const gf_field& gf) {
    const int t = prm.t;
    std::array<std::uint16_t, 256> ind{};

    while (true) {
        std::vector<std::uint8_t> buf(static_cast<std::size_t>(2 * t) * 2);
        stream.squeeze(buf);

        std::array<std::uint16_t, 256> nums{};
        for (int i = 0; i < 2 * t; ++i) {
            nums[static_cast<std::size_t>(i)] =
                load_gf(buf.data() + static_cast<std::size_t>(2 * i), gf.mask);
        }

        int count = 0;
        bool distinct = true;
        for (int i = 0; i < 2 * t && count < t; ++i) {
            if (nums[static_cast<std::size_t>(i)] < static_cast<std::uint16_t>(prm.n)) {
                ind[static_cast<std::size_t>(count++)] = nums[static_cast<std::size_t>(i)];
            }
        }
        if (count < t) {
            continue;
        }

        for (int i = 1; i < t && distinct; ++i) {
            for (int j = 0; j < i; ++j) {
                if (ind[static_cast<std::size_t>(i)] == ind[static_cast<std::size_t>(j)]) {
                    distinct = false;
                    break;
                }
            }
        }
        if (distinct) {
            break;
        }
    }

    std::fill(e.begin(), e.end(), std::uint8_t{0});
    for (int j = 0; j < t; ++j) {
        const std::uint16_t value = static_cast<std::uint16_t>(
            1u << (ind[static_cast<std::size_t>(j)] & 7));
        const std::uint16_t byte_index = static_cast<std::uint16_t>(ind[static_cast<std::size_t>(j)] >> 3);
        e[byte_index] |= static_cast<std::uint8_t>(value);
    }
}

void syndrome(std::vector<std::uint8_t>& s, const std::vector<std::uint8_t>& pk,
              const std::vector<std::uint8_t>& e, const cmce_params& prm) {
    const std::size_t n_bytes = prm.n_bytes;
    std::vector<std::uint8_t> row(n_bytes, 0);
    const std::uint8_t* pk_ptr = pk.data();

    const std::size_t tail = prm.pk_rows % 8;

    std::fill(s.begin(), s.end(), std::uint8_t{0});

    for (std::size_t i = 0; i < prm.pk_rows; ++i) {
        std::fill(row.begin(), row.end(), std::uint8_t{0});
        for (std::size_t j = 0; j < prm.pk_row_bytes; ++j) {
            row[n_bytes - prm.pk_row_bytes + j] = pk_ptr[j];
        }
        if (tail != 0) {
            for (std::size_t j = n_bytes - 1; j + 1 > n_bytes - prm.pk_row_bytes; --j) {
                row[j] = static_cast<std::uint8_t>((row[j] << tail) |
                                                   static_cast<std::uint8_t>(row[j - 1] >> (8 - tail)));
            }
        }
        row[i / 8] |= static_cast<std::uint8_t>(1u << (i % 8));

        std::uint8_t b = 0;
        for (std::size_t j = 0; j < n_bytes; ++j) {
            b ^= static_cast<std::uint8_t>(row[j] & e[j]);
        }
        b ^= static_cast<std::uint8_t>(b >> 4);
        b ^= static_cast<std::uint8_t>(b >> 2);
        b ^= static_cast<std::uint8_t>(b >> 1);
        b &= 1;

        s[i / 8] |= static_cast<std::uint8_t>(b << (i % 8));
        pk_ptr += prm.pk_row_bytes;
    }
}

std::vector<std::uint8_t> hash_ss(std::span<const std::uint8_t> preimage) {
    shake256 hash;
    hash.update(preimage);
    return hash.squeeze(32);
}

}  // namespace

// ---------------------------------------------------------------------------
// Public API.
// ---------------------------------------------------------------------------

cmce_sizes cmce_sizes_for(cmce_parameter_set set) noexcept {
    const cmce_params prm = make_params(set);
    cmce_sizes sizes{};
    sizes.public_key_bytes = prm.pk_rows * prm.pk_row_bytes;
    sizes.secret_key_bytes = 32 + 8 + prm.irr_bytes + prm.cond_bytes + prm.n_bytes;
    sizes.ciphertext_bytes = prm.synd_bytes;
    sizes.shared_secret_bytes = 32;
    sizes.delta_bytes = 32;
    sizes.coins_bytes = 32;
    return sizes;
}

cmce_keypair cmce_keygen(cmce_parameter_set set, std::span<const std::uint8_t> delta) {
    const cmce_params prm = make_params(set);
    const gf_field gf = field_for(prm);

    if (delta.size() != 32) {
        throw std::invalid_argument("cmce_keygen: delta must be 32 bytes");
    }

    const std::size_t total = static_cast<std::size_t>(1) << prm.m;
    const std::size_t r_bytes = prm.n_bytes + total * 4 + prm.irr_bytes + 32;

    cmce_keypair pair;
    pair.public_key.assign(prm.pk_rows * prm.pk_row_bytes, 0);
    pair.secret_key.assign(32 + 8 + prm.irr_bytes + prm.cond_bytes + prm.n_bytes, 0);

    std::array<std::uint8_t, 33> seed{};
    seed[0] = 0x40;
    std::memcpy(seed.data() + 1, delta.data(), 32);

    std::vector<std::uint8_t> r(r_bytes);
    std::vector<std::uint16_t> f(static_cast<std::size_t>(prm.t));
    std::vector<std::uint16_t> irr(static_cast<std::size_t>(prm.t));
    std::vector<std::uint32_t> perm(total);
    std::vector<std::int16_t> pi(static_cast<std::size_t>(total));
    std::vector<std::uint8_t> control(prm.cond_bytes);

    std::uint8_t* sk = pair.secret_key.data();
    const std::size_t g_off = 32 + 8;
    const std::size_t control_off = g_off + prm.irr_bytes;
    const std::size_t s_off = control_off + prm.cond_bytes;

    while (true) {
        shake256 shake;
        shake.update(seed);
        shake.squeeze(r);

        std::memcpy(sk, seed.data() + 1, 32);
        std::memcpy(seed.data() + 1, r.data() + r.size() - 32, 32);

        std::size_t off = r.size() - 32;

        off -= prm.irr_bytes;
        for (int i = 0; i < prm.t; ++i) {
            f[static_cast<std::size_t>(i)] =
                load_gf(r.data() + off + static_cast<std::size_t>(2 * i), gf.mask);
        }

        if (genpoly_gen(irr, f, gf, prm.t) != 0) {
            continue;
        }
        for (int i = 0; i < prm.t; ++i) {
            store_gf(sk + g_off + static_cast<std::size_t>(2 * i),
                     irr[static_cast<std::size_t>(i)]);
        }

        off -= total * 4;
        for (std::size_t i = 0; i < total; ++i) {
            perm[i] = load4(r.data() + off + i * 4);
        }

        std::uint64_t pivots = prm.fast_keygen ? 0 : 0xFFFFFFFFull;
        if (pk_gen(pair.public_key, sk + g_off, perm, pi, prm, gf, pivots) != 0) {
            continue;
        }

        controlbitsfrompermutation(control, pi, prm.m, static_cast<int>(total));
        std::memcpy(sk + control_off, control.data(), prm.cond_bytes);

        off -= prm.n_bytes;
        std::memcpy(sk + s_off, r.data() + off, prm.n_bytes);

        store8(sk + 32, pivots);
        break;
    }

    return pair;
}

cmce_encapsulation cmce_encapsulate(cmce_parameter_set set,
                                    std::span<const std::uint8_t> public_key,
                                    std::span<const std::uint8_t> coins) {
    const cmce_params prm = make_params(set);
    const gf_field gf = field_for(prm);
    const cmce_sizes sizes = cmce_sizes_for(set);

    if (public_key.size() != sizes.public_key_bytes) {
        throw std::invalid_argument("cmce_encapsulate: wrong public key length");
    }
    if (coins.size() != 32) {
        throw std::invalid_argument("cmce_encapsulate: coins must be 32 bytes");
    }

    std::vector<std::uint8_t> pk(public_key.begin(), public_key.end());

    shake256 stream;
    stream.update(coins);

    std::vector<std::uint8_t> e(prm.n_bytes);
    gen_e(e, stream, prm, gf);

    cmce_encapsulation result;
    result.ciphertext.assign(prm.synd_bytes, 0);
    syndrome(result.ciphertext, pk, e, prm);

    std::vector<std::uint8_t> preimage(1 + prm.n_bytes + prm.synd_bytes, 0);
    preimage[0] = 0x01;
    std::memcpy(preimage.data() + 1, e.data(), prm.n_bytes);
    std::memcpy(preimage.data() + 1 + prm.n_bytes, result.ciphertext.data(), prm.synd_bytes);

    result.shared_secret = hash_ss(preimage);
    return result;
}

std::vector<std::uint8_t> cmce_decapsulate(cmce_parameter_set set,
                                           std::span<const std::uint8_t> secret_key,
                                           std::span<const std::uint8_t> ciphertext) {
    const cmce_params prm = make_params(set);
    const gf_field gf = field_for(prm);
    const cmce_sizes sizes = cmce_sizes_for(set);

    if (secret_key.size() != sizes.secret_key_bytes) {
        throw std::invalid_argument("cmce_decapsulate: wrong secret key length");
    }
    if (ciphertext.size() != sizes.ciphertext_bytes) {
        throw std::invalid_argument("cmce_decapsulate: wrong ciphertext length");
    }

    const std::uint8_t* sk = secret_key.data();
    const std::size_t g_off = 32 + 8;
    const std::size_t control_off = g_off + prm.irr_bytes;
    const std::size_t s_off = control_off + prm.cond_bytes;

    std::vector<std::uint8_t> e(prm.n_bytes);
    const int ret = decrypt(e, sk + g_off, sk + control_off, ciphertext.data(), prm, gf);

    std::vector<std::uint8_t> preimage(1 + prm.n_bytes + prm.synd_bytes, 0);
    preimage[0] = static_cast<std::uint8_t>(ret == 0 ? 1 : 0);
    const std::uint8_t* fallback = sk + s_off;
    const std::uint8_t* chosen = (ret == 0) ? e.data() : fallback;
    std::memcpy(preimage.data() + 1, chosen, prm.n_bytes);
    std::memcpy(preimage.data() + 1 + prm.n_bytes, ciphertext.data(), prm.synd_bytes);

    return hash_ss(preimage);
}

}  // namespace crypto_static_lib
