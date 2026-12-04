#include "curve25519_internal.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace crypto_static_lib::detail {
namespace {

constexpr std::uint64_t kMask16 = 0xffff;

struct wide25519 {
    std::uint64_t v[16];
};

// p = 2^255 - 19 expressed as 16 x 16-bit limbs.
constexpr std::uint16_t kP[16] = {
    0xffed, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x7fff,
};

fe25519 canonicalize(wide25519 t) {
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 15; ++i) {
            std::uint64_t carry = t.v[i] >> 16;
            t.v[i] &= kMask16;
            t.v[i + 1] += carry;
        }
        std::uint64_t carry = t.v[15] >> 16;
        t.v[15] &= kMask16;
        t.v[0] += 38 * carry;
    }
    fe25519 r{};
    for (int i = 0; i < 16; ++i) {
        r.v[i] = static_cast<std::uint16_t>(t.v[i]);
    }
    return r;
}

void conditional_subtract_p(fe25519& a) {
    std::uint32_t t[16];
    std::uint32_t borrow = 0;
    for (int i = 0; i < 16; ++i) {
        std::int64_t difference = static_cast<std::int64_t>(a.v[i]) - kP[i] - borrow;
        borrow = difference < 0 ? 1u : 0u;
        if (difference < 0) {
            difference += 65536;
        }
        t[i] = static_cast<std::uint32_t>(difference);
    }
    const std::uint32_t no_borrow = borrow ^ 1u;
    const std::uint32_t mask = 0u - no_borrow;
    for (int i = 0; i < 16; ++i) {
        a.v[i] = static_cast<std::uint16_t>((a.v[i] & ~mask) | (t[i] & mask));
    }
}

fe25519 full_reduce(fe25519 a) {
    conditional_subtract_p(a);
    conditional_subtract_p(a);
    return a;
}

constexpr std::uint8_t kExponentPminus2[32] = {
    0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
};

constexpr std::uint8_t kExponentPminus5over8[32] = {
    0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f,
};

constexpr std::uint8_t kExponentPminus1over4[32] = {
    0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f,
};

constexpr std::uint8_t kScalarOrderLe[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

struct scalar25519 {
    std::uint64_t v[4];
};

scalar25519 scalar_from_order() {
    scalar25519 l{};
    for (int i = 0; i < 4; ++i) {
        std::uint64_t limb = 0;
        for (int j = 7; j >= 0; --j) {
            limb = (limb << 8) | kScalarOrderLe[i * 8 + j];
        }
        l.v[i] = limb;
    }
    return l;
}

scalar25519 scalar_add(const scalar25519& a, const scalar25519& b) {
    scalar25519 sum{};
    std::uint64_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        std::uint64_t partial = a.v[i] + b.v[i];
        std::uint64_t carry1 = partial < a.v[i] ? 1 : 0;
        std::uint64_t with_carry = partial + carry;
        std::uint64_t carry2 = with_carry < partial ? 1 : 0;
        sum.v[i] = with_carry;
        carry = carry1 | carry2;
    }
    return sum;
}

bool scalar_less_than(const scalar25519& a, const scalar25519& b) {
    for (int i = 3; i >= 0; --i) {
        if (a.v[i] != b.v[i]) {
            return a.v[i] < b.v[i];
        }
    }
    return false;
}

scalar25519 scalar_subtract(const scalar25519& a, const scalar25519& b) {
    scalar25519 difference{};
    std::uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const std::uint64_t term = b.v[i] + borrow;
        const std::uint64_t wrapped = term < b.v[i] ? 1 : 0;
        const std::uint64_t borrow_out = a.v[i] < term ? 1 : 0;
        difference.v[i] = a.v[i] - term;
        borrow = wrapped | borrow_out;
    }
    return difference;
}

scalar25519 scalar_select(const scalar25519& a, const scalar25519& b, std::uint8_t bit) {
    const std::uint64_t mask = 0 - static_cast<std::uint64_t>(bit & 1);
    scalar25519 r{};
    for (int i = 0; i < 4; ++i) {
        r.v[i] = (a.v[i] & mask) | (b.v[i] & ~mask);
    }
    return r;
}

scalar25519 scalar_add_mod(const scalar25519& a, const scalar25519& b) {
    const scalar25519 l = scalar_from_order();
    scalar25519 sum = scalar_add(a, b);
    scalar25519 reduced = scalar_subtract(sum, l);
    return scalar_less_than(sum, l) ? sum : reduced;
}

scalar25519 scalar_double_mod(const scalar25519& a) {
    scalar25519 doubled = scalar_add(a, a);
    const scalar25519 l = scalar_from_order();
    scalar25519 reduced = scalar_subtract(doubled, l);
    return scalar_less_than(doubled, l) ? doubled : reduced;
}

void scalar_to_bytes(const scalar25519& s, std::uint8_t out[32]) {
    for (int i = 0; i < 4; ++i) {
        std::uint64_t limb = s.v[i];
        for (int j = 0; j < 8; ++j) {
            out[i * 8 + j] = static_cast<std::uint8_t>(limb & 0xff);
            limb >>= 8;
        }
    }
}

scalar25519 reduce_bytes(const std::uint8_t* input, std::size_t length) {
    scalar25519 r{};
    for (std::size_t bit_index = length * 8; bit_index-- > 0;) {
        r = scalar_double_mod(r);
        const std::uint8_t bit = static_cast<std::uint8_t>(
            (input[bit_index / 8] >> (bit_index % 8)) & 1);
        r = scalar_add_mod(r, scalar25519{{bit, 0, 0, 0}});
    }
    return r;
}

bool bytes_less_than_order(const std::uint8_t bytes[32]) {
    for (int i = 31; i >= 0; --i) {
        if (bytes[i] != kScalarOrderLe[i]) {
            return bytes[i] < kScalarOrderLe[i];
        }
    }
    return false;
}

bool all_zero(const std::uint8_t* bytes, std::size_t length) {
    std::uint8_t accumulator = 0;
    for (std::size_t i = 0; i < length; ++i) {
        accumulator |= bytes[i];
    }
    return accumulator == 0;
}

}  // namespace

fe25519 fe25519_zero() {
    fe25519 r{};
    return r;
}

fe25519 fe25519_one() {
    fe25519 r{};
    r.v[0] = 1;
    return r;
}

fe25519 fe25519_from_u64(std::uint64_t value) {
    fe25519 r{};
    for (int i = 0; i < 4; ++i) {
        r.v[i] = static_cast<std::uint16_t>(value & kMask16);
        value >>= 16;
    }
    return full_reduce(r);
}

fe25519 fe25519_from_bytes(const std::uint8_t bytes[32]) {
    wide25519 t{};
    for (int i = 0; i < 16; ++i) {
        t.v[i] = static_cast<std::uint64_t>(bytes[2 * i]) |
                 (static_cast<std::uint64_t>(bytes[2 * i + 1]) << 8);
    }
    return full_reduce(canonicalize(t));
}

std::array<std::uint8_t, 32> fe25519_to_bytes(const fe25519& value) {
    const fe25519 reduced = full_reduce(value);
    std::array<std::uint8_t, 32> out{};
    for (int i = 0; i < 16; ++i) {
        out[2 * i] = static_cast<std::uint8_t>(reduced.v[i] & 0xff);
        out[2 * i + 1] = static_cast<std::uint8_t>(reduced.v[i] >> 8);
    }
    return out;
}

bool fe25519_bytes_are_canonical(const std::uint8_t bytes[32]) {
    if ((bytes[31] & 0x80) != 0) {
        return false;
    }
    for (int i = 31; i >= 0; --i) {
        const std::uint8_t p_byte = (i == 31) ? 0x7f
                                              : (i == 30 ? 0xff : (i == 0 ? 0xed : 0xff));
        if (bytes[i] != p_byte) {
            return bytes[i] < p_byte;
        }
    }
    return false;
}

fe25519 fe25519_add(const fe25519& a, const fe25519& b) {
    wide25519 t{};
    for (int i = 0; i < 16; ++i) {
        t.v[i] = static_cast<std::uint64_t>(a.v[i]) + b.v[i];
    }
    return full_reduce(canonicalize(t));
}

fe25519 fe25519_sub(const fe25519& a, const fe25519& b) {
    wide25519 t{};
    for (int i = 0; i < 16; ++i) {
        const std::uint64_t p2 = static_cast<std::uint64_t>(kP[i]) * 2;
        t.v[i] = static_cast<std::uint64_t>(a.v[i]) + p2 - b.v[i];
    }
    return full_reduce(canonicalize(t));
}

fe25519 fe25519_neg(const fe25519& a) {
    return fe25519_sub(fe25519_zero(), a);
}

fe25519 fe25519_mul(const fe25519& a, const fe25519& b) {
    std::uint64_t t[31] = {};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += static_cast<std::uint64_t>(a.v[i]) * b.v[j];
        }
    }
    for (int k = 30; k >= 16; --k) {
        t[k - 16] += 38 * t[k];
    }
    wide25519 wide{};
    for (int i = 0; i < 16; ++i) {
        wide.v[i] = t[i];
    }
    return full_reduce(canonicalize(wide));
}

fe25519 fe25519_sqr(const fe25519& a) {
    return fe25519_mul(a, a);
}

fe25519 fe25519_pow(const fe25519& a, const std::uint8_t exponent_le[32]) {
    fe25519 result = fe25519_one();
    for (int bit = 255; bit >= 0; --bit) {
        result = fe25519_sqr(result);
        const fe25519 multiplied = fe25519_mul(result, a);
        const std::uint8_t value = static_cast<std::uint8_t>(
            (exponent_le[bit / 8] >> (bit % 8)) & 1);
        result = fe25519_select(multiplied, result, value);
    }
    return result;
}

fe25519 fe25519_invert(const fe25519& a) {
    return fe25519_pow(a, kExponentPminus2);
}

bool fe25519_is_zero(const fe25519& a) {
    const fe25519 reduced = full_reduce(a);
    std::uint16_t accumulator = 0;
    for (int i = 0; i < 16; ++i) {
        accumulator = static_cast<std::uint16_t>(accumulator | reduced.v[i]);
    }
    return accumulator == 0;
}

bool fe25519_is_negative(const fe25519& a) {
    return (full_reduce(a).v[0] & 1) != 0;
}

bool fe25519_is_equal(const fe25519& a, const fe25519& b) {
    const fe25519 x = full_reduce(a);
    const fe25519 y = full_reduce(b);
    std::uint16_t accumulator = 0;
    for (int i = 0; i < 16; ++i) {
        accumulator = static_cast<std::uint16_t>(accumulator | (x.v[i] ^ y.v[i]));
    }
    return accumulator == 0;
}

fe25519 fe25519_abs(const fe25519& a) {
    return fe25519_is_negative(a) ? fe25519_neg(a) : a;
}

fe25519 fe25519_select(const fe25519& a, const fe25519& b, std::uint8_t bit) {
    const std::uint16_t mask = static_cast<std::uint16_t>(0 - static_cast<std::uint16_t>(bit & 1));
    fe25519 r{};
    for (int i = 0; i < 16; ++i) {
        r.v[i] = static_cast<std::uint16_t>((a.v[i] & mask) | (b.v[i] & ~mask));
    }
    return full_reduce(r);
}

void fe25519_cswap(fe25519& a, fe25519& b, std::uint8_t bit) {
    const std::uint16_t mask = static_cast<std::uint16_t>(0 - static_cast<std::uint16_t>(bit & 1));
    for (int i = 0; i < 16; ++i) {
        const std::uint16_t difference = static_cast<std::uint16_t>(mask & (a.v[i] ^ b.v[i]));
        a.v[i] = static_cast<std::uint16_t>(a.v[i] ^ difference);
        b.v[i] = static_cast<std::uint16_t>(b.v[i] ^ difference);
    }
}

sqrt_ratio25519 fe25519_sqrt_ratio_m1(const fe25519& u, const fe25519& v) {
    const fe25519 sqrt_m1 = fe25519_sqrt_m1();
    const fe25519 v2 = fe25519_sqr(v);
    const fe25519 v3 = fe25519_mul(v2, v);
    const fe25519 v4 = fe25519_sqr(v2);
    const fe25519 v7 = fe25519_mul(v3, v4);
    fe25519 r = fe25519_mul(fe25519_mul(u, v3),
                            fe25519_pow(fe25519_mul(u, v7), kExponentPminus5over8));
    const fe25519 check = fe25519_mul(v, fe25519_sqr(r));
    const bool correct = fe25519_is_equal(check, u);
    const bool flipped = fe25519_is_equal(check, fe25519_neg(u));
    const bool flipped_i = fe25519_is_equal(check, fe25519_neg(fe25519_mul(u, sqrt_m1)));
    if (flipped || flipped_i) {
        r = fe25519_mul(r, sqrt_m1);
    }
    r = fe25519_abs(r);
    return sqrt_ratio25519{correct || flipped, r};
}

const fe25519& fe25519_d() {
    static const fe25519 value = [] {
        const fe25519 numerator = fe25519_from_u64(121665);
        const fe25519 denominator = fe25519_from_u64(121666);
        return fe25519_neg(fe25519_mul(numerator, fe25519_invert(denominator)));
    }();
    return value;
}

const fe25519& fe25519_sqrt_m1() {
    static const fe25519 value = [] {
        const fe25519 two = fe25519_from_u64(2);
        return fe25519_pow(two, kExponentPminus1over4);
    }();
    return value;
}

const fe25519& fe25519_sqrt_ad_minus_one() {
    static const fe25519 value = [] {
        const fe25519 d = fe25519_d();
        const fe25519 minus_d_minus_one = fe25519_neg(fe25519_add(d, fe25519_one()));
        const sqrt_ratio25519 result =
            fe25519_sqrt_ratio_m1(minus_d_minus_one, fe25519_one());
        // RFC 9496 uses the odd (negative) root of sqrt(a*d - 1).
        return fe25519_neg(result.r);
    }();
    return value;
}

const fe25519& fe25519_invsqrt_a_minus_d() {
    static const fe25519 value = [] {
        const fe25519 a_minus_d = fe25519_sub(fe25519_neg(fe25519_one()), fe25519_d());
        const sqrt_ratio25519 result = fe25519_sqrt_ratio_m1(fe25519_one(), a_minus_d);
        return result.r;
    }();
    return value;
}

const fe25519& fe25519_one_minus_d_sq() {
    static const fe25519 value = [] {
        const fe25519 d = fe25519_d();
        return fe25519_sub(fe25519_one(), fe25519_sqr(d));
    }();
    return value;
}

const fe25519& fe25519_d_minus_one_sq() {
    static const fe25519 value = [] {
        const fe25519 d_minus_one = fe25519_sub(fe25519_d(), fe25519_one());
        return fe25519_sqr(d_minus_one);
    }();
    return value;
}

point25519 point25519_identity() {
    point25519 p{};
    p.X = fe25519_zero();
    p.Y = fe25519_one();
    p.Z = fe25519_one();
    p.T = fe25519_zero();
    return p;
}

point25519 point25519_from_xy(const fe25519& x, const fe25519& y) {
    point25519 p{};
    p.X = x;
    p.Y = y;
    p.Z = fe25519_one();
    p.T = fe25519_mul(x, y);
    return p;
}

point25519 point25519_add(const point25519& a, const point25519& b) {
    const fe25519 two = fe25519_from_u64(2);
    const fe25519 d2 = fe25519_mul(fe25519_d(), two);
    const fe25519 A = fe25519_mul(fe25519_sub(a.Y, a.X), fe25519_sub(b.Y, b.X));
    const fe25519 B = fe25519_mul(fe25519_add(a.Y, a.X), fe25519_add(b.Y, b.X));
    const fe25519 C = fe25519_mul(a.T, fe25519_mul(d2, b.T));
    const fe25519 D = fe25519_mul(a.Z, fe25519_mul(two, b.Z));
    const fe25519 E = fe25519_sub(B, A);
    const fe25519 F = fe25519_sub(D, C);
    const fe25519 G = fe25519_add(D, C);
    const fe25519 H = fe25519_add(B, A);
    point25519 r{};
    r.X = fe25519_mul(E, F);
    r.Y = fe25519_mul(G, H);
    r.T = fe25519_mul(E, H);
    r.Z = fe25519_mul(F, G);
    return r;
}

point25519 point25519_double(const point25519& a) {
    const fe25519 two = fe25519_from_u64(2);
    const fe25519 A = fe25519_sqr(a.X);
    const fe25519 B = fe25519_sqr(a.Y);
    const fe25519 C = fe25519_mul(two, fe25519_sqr(a.Z));
    const fe25519 H = fe25519_add(A, B);
    const fe25519 E = fe25519_sub(H, fe25519_sqr(fe25519_add(a.X, a.Y)));
    const fe25519 G = fe25519_sub(A, B);
    const fe25519 F = fe25519_add(C, G);
    point25519 r{};
    r.X = fe25519_mul(E, F);
    r.Y = fe25519_mul(G, H);
    r.T = fe25519_mul(E, H);
    r.Z = fe25519_mul(F, G);
    return r;
}

point25519 point25519_scalar_mult(const point25519& p, const std::uint8_t scalar[32],
                                  int scalar_bits) {
    point25519 result = point25519_identity();
    for (int bit = scalar_bits - 1; bit >= 0; --bit) {
        result = point25519_double(result);
        const point25519 added = point25519_add(result, p);
        const std::uint8_t value =
            static_cast<std::uint8_t>((scalar[bit / 8] >> (bit % 8)) & 1);
        result.X = fe25519_select(added.X, result.X, value);
        result.Y = fe25519_select(added.Y, result.Y, value);
        result.Z = fe25519_select(added.Z, result.Z, value);
        result.T = fe25519_select(added.T, result.T, value);
    }
    return result;
}

point25519 point25519_conditional_negate(const point25519& p, std::uint8_t bit) {
    point25519 r = p;
    r.X = fe25519_select(fe25519_neg(p.X), p.X, bit);
    r.T = fe25519_select(fe25519_neg(p.T), p.T, bit);
    return r;
}

bool point25519_equal(const point25519& a, const point25519& b) {
    const fe25519 lhs = fe25519_mul(a.X, b.Z);
    const fe25519 rhs = fe25519_mul(b.X, a.Z);
    const fe25519 lhs_y = fe25519_mul(a.Y, b.Z);
    const fe25519 rhs_y = fe25519_mul(b.Y, a.Z);
    return fe25519_is_equal(lhs, rhs) && fe25519_is_equal(lhs_y, rhs_y);
}

bool point25519_decode(const std::uint8_t bytes[32], point25519& out) {
    std::uint8_t y_bytes[32];
    std::memcpy(y_bytes, bytes, 32);
    const std::uint8_t sign = static_cast<std::uint8_t>(y_bytes[31] >> 7);
    y_bytes[31] &= 0x7f;
    if (!fe25519_bytes_are_canonical(y_bytes)) {
        return false;
    }
    const fe25519 y = fe25519_from_bytes(y_bytes);
    const fe25519 y2 = fe25519_sqr(y);
    const fe25519 u = fe25519_sub(y2, fe25519_one());
    const fe25519 v = fe25519_add(fe25519_mul(fe25519_d(), y2), fe25519_one());
    const sqrt_ratio25519 sqrt = fe25519_sqrt_ratio_m1(u, v);
    if (!sqrt.was_square) {
        return false;
    }
    fe25519 x = sqrt.r;
    if (fe25519_is_zero(x) && sign != 0) {
        return false;
    }
    if (static_cast<std::uint8_t>(fe25519_is_negative(x)) != sign) {
        x = fe25519_neg(x);
    }
    out = point25519_from_xy(x, y);
    return true;
}

std::array<std::uint8_t, 32> point25519_encode(const point25519& p) {
    const fe25519 z_inv = fe25519_invert(p.Z);
    const fe25519 x = fe25519_mul(p.X, z_inv);
    const fe25519 y = fe25519_mul(p.Y, z_inv);
    std::array<std::uint8_t, 32> out = fe25519_to_bytes(y);
    if (fe25519_is_negative(x)) {
        out[31] |= 0x80;
    }
    return out;
}

const point25519& point25519_base() {
    static const point25519 value = [] {
        std::uint8_t encoding[32];
        std::memset(encoding, 0x66, sizeof(encoding));
        encoding[0] = 0x58;
        point25519 p{};
        if (!point25519_decode(encoding, p)) {
            return point25519_identity();
        }
        return p;
    }();
    return value;
}

bool scalar25519_is_canonical(const std::uint8_t scalar[32]) {
    return bytes_less_than_order(scalar);
}

void scalar25519_reduce(std::uint8_t out[32], const std::uint8_t* input,
                        std::size_t length) {
    scalar_to_bytes(reduce_bytes(input, length), out);
}

void scalar25519_muladd(std::uint8_t out[32], const std::uint8_t a[32],
                        const std::uint8_t b[32], const std::uint8_t c[32]) {
    const scalar25519 ar = reduce_bytes(a, 32);
    const scalar25519 br = reduce_bytes(b, 32);
    const scalar25519 cr = reduce_bytes(c, 32);
    scalar25519 result{};
    for (int bit = 255; bit >= 0; --bit) {
        result = scalar_double_mod(result);
        const scalar25519 with_b = scalar_add_mod(result, br);
        const std::uint8_t value =
            static_cast<std::uint8_t>((a[bit / 8] >> (bit % 8)) & 1);
        result = scalar_select(with_b, result, value);
    }
    result = scalar_add_mod(result, cr);
    scalar_to_bytes(result, out);
    (void)ar;
}

std::array<std::uint8_t, 32> x25519_impl(const std::uint8_t scalar[32],
                                         const std::uint8_t u_coordinate[32]) {
    std::uint8_t clamped[32];
    std::memcpy(clamped, scalar, 32);
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;

    std::uint8_t u_bytes[32];
    std::memcpy(u_bytes, u_coordinate, 32);
    u_bytes[31] &= 0x7f;
    const fe25519 x1 = fe25519_from_bytes(u_bytes);

    fe25519 x2 = fe25519_one();
    fe25519 z2 = fe25519_zero();
    fe25519 x3 = x1;
    fe25519 z3 = fe25519_one();
    std::uint8_t swap = 0;
    const fe25519 a24 = fe25519_from_u64(121665);

    for (int bit = 254; bit >= 0; --bit) {
        const std::uint8_t value =
            static_cast<std::uint8_t>((clamped[bit / 8] >> (bit % 8)) & 1);
        swap ^= value;
        fe25519_cswap(x2, x3, swap);
        fe25519_cswap(z2, z3, swap);
        swap = value;

        const fe25519 A = fe25519_add(x2, z2);
        const fe25519 AA = fe25519_sqr(A);
        const fe25519 B = fe25519_sub(x2, z2);
        const fe25519 BB = fe25519_sqr(B);
        const fe25519 E = fe25519_sub(AA, BB);
        const fe25519 C = fe25519_add(x3, z3);
        const fe25519 D = fe25519_sub(x3, z3);
        const fe25519 DA = fe25519_mul(D, A);
        const fe25519 CB = fe25519_mul(C, B);
        x3 = fe25519_sqr(fe25519_add(DA, CB));
        z3 = fe25519_mul(x1, fe25519_sqr(fe25519_sub(DA, CB)));
        x2 = fe25519_mul(AA, BB);
        z2 = fe25519_mul(E, fe25519_add(AA, fe25519_mul(a24, E)));
    }
    fe25519_cswap(x2, x3, swap);
    fe25519_cswap(z2, z3, swap);

    const fe25519 result = fe25519_mul(x2, fe25519_invert(z2));
    std::array<std::uint8_t, 32> out = fe25519_to_bytes(result);
    out[31] &= 0x7f;
    if (all_zero(out.data(), out.size())) {
        return out;
    }
    return out;
}

}  // namespace crypto_static_lib::detail
