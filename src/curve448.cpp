#include "curve448_internal.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace crypto_static_lib::detail {
namespace {

constexpr std::uint64_t kMask28 = 0x0fffffff;
constexpr std::size_t kScalarLimbs = 7;

struct wide448 {
    std::uint64_t v[16];
};

// p = 2^448 - 2^224 - 1 expressed as 16 x 28-bit limbs.
constexpr std::uint32_t kP[16] = {
    0x0fffffff, 0x0fffffff, 0x0fffffff, 0x0fffffff,
    0x0fffffff, 0x0fffffff, 0x0fffffff, 0x0fffffff,
    0x0ffffffe, 0x0fffffff, 0x0fffffff, 0x0fffffff,
    0x0fffffff, 0x0fffffff, 0x0fffffff, 0x0fffffff,
};

constexpr std::uint8_t kExponentPminus2[56] = {
    0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

constexpr std::uint8_t kExponentPminus3over4[56] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbf, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
};

constexpr std::uint8_t kExponentPplus1over4[56] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
};

constexpr std::uint8_t kScalarOrderLe[56] = {
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
    0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
};

constexpr char kEd448BaseX[] =
    "5ec00cc72ba826268e93008be1803b431165b62af71aae1264a4d3a324e36dea"
    "67170f477065149eda36bf22a6151d22ed0ded6bc670194f";
constexpr char kEd448BaseY[] =
    "14fa30f25b790898adc8d74e2c13bdfdc4397ce61cffd33ad7c2a0051e9c7887"
    "4098a36c7373ea4b62c7c9563720768824bcb66e71463f69";

fe448 canonicalize(wide448 t) {
    for (int round = 0; round < 4; ++round) {
        for (int i = 0; i < 15; ++i) {
            const std::uint64_t carry = t.v[i] >> 28;
            t.v[i] &= kMask28;
            t.v[i + 1] += carry;
        }
        const std::uint64_t carry = t.v[15] >> 28;
        t.v[15] &= kMask28;
        t.v[0] += carry;
        t.v[8] += carry;
    }
    fe448 r{};
    for (int i = 0; i < 16; ++i) {
        r.v[i] = static_cast<std::uint32_t>(t.v[i]);
    }
    return r;
}

void conditional_subtract_p(fe448& a) {
    std::uint32_t t[16];
    std::uint32_t borrow = 0;
    for (int i = 0; i < 16; ++i) {
        std::int64_t difference = static_cast<std::int64_t>(a.v[i]) - kP[i] - borrow;
        borrow = difference < 0 ? 1u : 0u;
        if (difference < 0) {
            difference += static_cast<std::int64_t>(1) << 28;
        }
        t[i] = static_cast<std::uint32_t>(difference);
    }
    const std::uint32_t mask = 0u - (borrow ^ 1u);
    for (int i = 0; i < 16; ++i) {
        a.v[i] = (a.v[i] & ~mask) | (t[i] & mask);
    }
}

fe448 full_reduce(fe448 a) {
    conditional_subtract_p(a);
    conditional_subtract_p(a);
    return a;
}

bool hex_nibble(char c, std::uint8_t& out) {
    if (c >= '0' && c <= '9') {
        out = static_cast<std::uint8_t>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        out = static_cast<std::uint8_t>(c - 'a' + 10);
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        out = static_cast<std::uint8_t>(c - 'A' + 10);
        return true;
    }
    return false;
}

fe448 fe_from_hex(const char* hex, std::size_t byte_count) {
    std::array<std::uint8_t, 56> bytes{};
    for (std::size_t i = 0; i < byte_count; ++i) {
        std::uint8_t high = 0;
        std::uint8_t low = 0;
        hex_nibble(hex[2 * i], high);
        hex_nibble(hex[2 * i + 1], low);
        bytes[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return fe448_from_bytes(bytes.data());
}

struct scalar448 {
    std::uint64_t v[kScalarLimbs];
};

scalar448 scalar_from_order() {
    scalar448 l{};
    for (std::size_t i = 0; i < kScalarLimbs; ++i) {
        std::uint64_t limb = 0;
        for (int j = 7; j >= 0; --j) {
            limb = (limb << 8) | kScalarOrderLe[i * 8 + j];
        }
        l.v[i] = limb;
    }
    return l;
}

scalar448 scalar_add(const scalar448& a, const scalar448& b) {
    scalar448 sum{};
    std::uint64_t carry = 0;
    for (std::size_t i = 0; i < kScalarLimbs; ++i) {
        const std::uint64_t partial = a.v[i] + b.v[i];
        const std::uint64_t carry1 = partial < a.v[i] ? 1 : 0;
        const std::uint64_t with_carry = partial + carry;
        const std::uint64_t carry2 = with_carry < partial ? 1 : 0;
        sum.v[i] = with_carry;
        carry = carry1 | carry2;
    }
    return sum;
}

bool scalar_less_than(const scalar448& a, const scalar448& b) {
    for (std::size_t i = kScalarLimbs; i-- > 0;) {
        if (a.v[i] != b.v[i]) {
            return a.v[i] < b.v[i];
        }
    }
    return false;
}

scalar448 scalar_subtract(const scalar448& a, const scalar448& b) {
    scalar448 difference{};
    std::uint64_t borrow = 0;
    for (std::size_t i = 0; i < kScalarLimbs; ++i) {
        const std::uint64_t term = b.v[i] + borrow;
        const std::uint64_t wrapped = term < b.v[i] ? 1 : 0;
        const std::uint64_t borrow_out = a.v[i] < term ? 1 : 0;
        difference.v[i] = a.v[i] - term;
        borrow = wrapped | borrow_out;
    }
    return difference;
}

scalar448 scalar_select(const scalar448& a, const scalar448& b, std::uint8_t bit) {
    const std::uint64_t mask = 0 - static_cast<std::uint64_t>(bit & 1);
    scalar448 r{};
    for (std::size_t i = 0; i < kScalarLimbs; ++i) {
        r.v[i] = (a.v[i] & mask) | (b.v[i] & ~mask);
    }
    return r;
}

scalar448 scalar_add_mod(const scalar448& a, const scalar448& b) {
    const scalar448 l = scalar_from_order();
    const scalar448 sum = scalar_add(a, b);
    const scalar448 reduced = scalar_subtract(sum, l);
    return scalar_less_than(sum, l) ? sum : reduced;
}

scalar448 scalar_double_mod(const scalar448& a) {
    const scalar448 doubled = scalar_add(a, a);
    const scalar448 l = scalar_from_order();
    const scalar448 reduced = scalar_subtract(doubled, l);
    return scalar_less_than(doubled, l) ? doubled : reduced;
}

void scalar_to_bytes(const scalar448& s, std::uint8_t out[56]) {
    for (std::size_t i = 0; i < kScalarLimbs; ++i) {
        std::uint64_t limb = s.v[i];
        for (int j = 0; j < 8; ++j) {
            out[i * 8 + j] = static_cast<std::uint8_t>(limb & 0xff);
            limb >>= 8;
        }
    }
}

scalar448 reduce_bytes(const std::uint8_t* input, std::size_t length) {
    scalar448 r{};
    for (std::size_t bit_index = length * 8; bit_index-- > 0;) {
        r = scalar_double_mod(r);
        const std::uint8_t bit = static_cast<std::uint8_t>(
            (input[bit_index / 8] >> (bit_index % 8)) & 1);
        r = scalar_add_mod(r, scalar448{{bit, 0, 0, 0, 0, 0, 0}});
    }
    return r;
}

bool bytes_less_than_order(const std::uint8_t bytes[56]) {
    for (int i = 55; i >= 0; --i) {
        if (bytes[i] != kScalarOrderLe[i]) {
            return bytes[i] < kScalarOrderLe[i];
        }
    }
    return false;
}

bool all_zero(const std::uint8_t* bytes, std::size_t length) {
    std::uint8_t accumulator = 0;
    for (std::size_t i = 0; i < length; ++i) {
        accumulator = static_cast<std::uint8_t>(accumulator | bytes[i]);
    }
    return accumulator == 0;
}

}  // namespace

fe448 fe448_zero() {
    fe448 r{};
    return r;
}

fe448 fe448_one() {
    fe448 r{};
    r.v[0] = 1;
    return r;
}

fe448 fe448_from_u64(std::uint64_t value) {
    wide448 t{};
    for (int i = 0; i < 3; ++i) {
        t.v[i] = value & kMask28;
        value >>= 28;
    }
    return full_reduce(canonicalize(t));
}

fe448 fe448_from_bytes(const std::uint8_t bytes[56]) {
    wide448 t{};
    for (std::size_t bit = 0; bit < 448; ++bit) {
        const std::uint8_t value = static_cast<std::uint8_t>(
            (bytes[bit / 8] >> (bit % 8)) & 1);
        t.v[bit / 28] |= static_cast<std::uint64_t>(value) << (bit % 28);
    }
    return full_reduce(canonicalize(t));
}

std::array<std::uint8_t, 56> fe448_to_bytes(const fe448& value) {
    const fe448 reduced = full_reduce(value);
    std::array<std::uint8_t, 56> out{};
    for (std::size_t bit = 0; bit < 448; ++bit) {
        const std::uint8_t value_bit = static_cast<std::uint8_t>(
            (reduced.v[bit / 28] >> (bit % 28)) & 1);
        out[bit / 8] = static_cast<std::uint8_t>(out[bit / 8] | (value_bit << (bit % 8)));
    }
    return out;
}

bool fe448_bytes_are_canonical(const std::uint8_t bytes[56]) {
    for (int i = 55; i >= 0; --i) {
        const std::uint8_t p_byte = (i == 28) ? 0xfe : 0xff;
        if (bytes[i] != p_byte) {
            return bytes[i] < p_byte;
        }
    }
    return false;
}

fe448 fe448_add(const fe448& a, const fe448& b) {
    wide448 t{};
    for (int i = 0; i < 16; ++i) {
        t.v[i] = static_cast<std::uint64_t>(a.v[i]) + b.v[i];
    }
    return full_reduce(canonicalize(t));
}

fe448 fe448_sub(const fe448& a, const fe448& b) {
    wide448 t{};
    for (int i = 0; i < 16; ++i) {
        t.v[i] = static_cast<std::uint64_t>(a.v[i]) +
                 static_cast<std::uint64_t>(kP[i]) * 2 - b.v[i];
    }
    return full_reduce(canonicalize(t));
}

fe448 fe448_neg(const fe448& a) {
    return fe448_sub(fe448_zero(), a);
}

fe448 fe448_mul(const fe448& a, const fe448& b) {
    std::uint64_t t[31] = {};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += static_cast<std::uint64_t>(a.v[i]) * b.v[j];
        }
    }
    for (int k = 30; k >= 16; --k) {
        t[k - 16] += t[k];
        t[k - 8] += t[k];
    }
    wide448 wide{};
    for (int i = 0; i < 16; ++i) {
        wide.v[i] = t[i];
    }
    return full_reduce(canonicalize(wide));
}

fe448 fe448_sqr(const fe448& a) {
    return fe448_mul(a, a);
}

fe448 fe448_pow(const fe448& a, const std::uint8_t exponent_le[56]) {
    fe448 result = fe448_one();
    for (int bit = 447; bit >= 0; --bit) {
        result = fe448_sqr(result);
        const fe448 multiplied = fe448_mul(result, a);
        const std::uint8_t value = static_cast<std::uint8_t>(
            (exponent_le[bit / 8] >> (bit % 8)) & 1);
        result = fe448_select(multiplied, result, value);
    }
    return result;
}

fe448 fe448_invert(const fe448& a) {
    return fe448_pow(a, kExponentPminus2);
}

bool fe448_is_zero(const fe448& a) {
    const fe448 reduced = full_reduce(a);
    std::uint32_t accumulator = 0;
    for (int i = 0; i < 16; ++i) {
        accumulator |= reduced.v[i];
    }
    return accumulator == 0;
}

bool fe448_is_negative(const fe448& a) {
    return (full_reduce(a).v[0] & 1) != 0;
}

bool fe448_is_equal(const fe448& a, const fe448& b) {
    const fe448 x = full_reduce(a);
    const fe448 y = full_reduce(b);
    std::uint32_t accumulator = 0;
    for (int i = 0; i < 16; ++i) {
        accumulator |= x.v[i] ^ y.v[i];
    }
    return accumulator == 0;
}

fe448 fe448_abs(const fe448& a) {
    return fe448_is_negative(a) ? fe448_neg(a) : a;
}

fe448 fe448_select(const fe448& a, const fe448& b, std::uint8_t bit) {
    const std::uint32_t mask = 0u - static_cast<std::uint32_t>(bit & 1);
    fe448 r{};
    for (int i = 0; i < 16; ++i) {
        r.v[i] = (a.v[i] & mask) | (b.v[i] & ~mask);
    }
    return full_reduce(r);
}

void fe448_cswap(fe448& a, fe448& b, std::uint8_t bit) {
    const std::uint32_t mask = 0u - static_cast<std::uint32_t>(bit & 1);
    for (int i = 0; i < 16; ++i) {
        const std::uint32_t difference = mask & (a.v[i] ^ b.v[i]);
        a.v[i] ^= difference;
        b.v[i] ^= difference;
    }
}

sqrt_ratio448 fe448_sqrt_ratio_m1(const fe448& u, const fe448& v) {
    const fe448 uv = fe448_mul(u, v);
    const fe448 power = fe448_pow(uv, kExponentPminus3over4);
    fe448 r = fe448_mul(u, power);
    const fe448 check = fe448_mul(v, fe448_sqr(r));
    const bool was_square = fe448_is_equal(check, u);
    r = fe448_abs(r);
    return sqrt_ratio448{was_square, r};
}

const fe448& fe448_d() {
    static const fe448 value = [] {
        return fe448_neg(fe448_from_u64(39081));
    }();
    return value;
}

const fe448& fe448_sqrt_minus_d() {
    static const fe448 value = [] {
        // RFC 9496 specifies the negative (odd) root of -d.
        return fe448_neg(fe448_pow(fe448_neg(fe448_d()), kExponentPplus1over4));
    }();
    return value;
}

const fe448& fe448_invsqrt_minus_d() {
    static const fe448 value = [] {
        return fe448_invert(fe448_sqrt_minus_d());
    }();
    return value;
}

const fe448& fe448_one_minus_d() {
    static const fe448 value = [] {
        return fe448_sub(fe448_one(), fe448_d());
    }();
    return value;
}

const fe448& fe448_one_minus_two_d() {
    static const fe448 value = [] {
        const fe448 two_d = fe448_mul(fe448_from_u64(2), fe448_d());
        return fe448_sub(fe448_one(), two_d);
    }();
    return value;
}

point448 point448_identity() {
    point448 p{};
    p.X = fe448_zero();
    p.Y = fe448_one();
    p.Z = fe448_one();
    p.T = fe448_zero();
    return p;
}

point448 point448_from_xy(const fe448& x, const fe448& y) {
    point448 p{};
    p.X = x;
    p.Y = y;
    p.Z = fe448_one();
    p.T = fe448_mul(x, y);
    return p;
}

point448 point448_add(const point448& a, const point448& b) {
    const fe448 A = fe448_mul(a.X, b.X);
    const fe448 B = fe448_mul(a.Y, b.Y);
    const fe448 C = fe448_mul(a.T, fe448_mul(fe448_d(), b.T));
    const fe448 D = fe448_mul(a.Z, b.Z);
    const fe448 E = fe448_sub(fe448_sub(fe448_mul(fe448_add(a.X, a.Y),
                                                  fe448_add(b.X, b.Y)),
                                        A),
                               B);
    const fe448 F = fe448_sub(D, C);
    const fe448 G = fe448_add(D, C);
    const fe448 H = fe448_sub(B, A);
    point448 r{};
    r.X = fe448_mul(E, F);
    r.Y = fe448_mul(G, H);
    r.T = fe448_mul(E, H);
    r.Z = fe448_mul(F, G);
    return r;
}

point448 point448_double(const point448& a) {
    const fe448 A = fe448_sqr(a.X);
    const fe448 B = fe448_sqr(a.Y);
    const fe448 C = fe448_mul(fe448_from_u64(2), fe448_sqr(a.Z));
    const fe448 D = A;
    const fe448 E = fe448_sub(fe448_sub(fe448_sqr(fe448_add(a.X, a.Y)), A), B);
    const fe448 G = fe448_add(D, B);
    const fe448 F = fe448_sub(G, C);
    const fe448 H = fe448_sub(D, B);
    point448 r{};
    r.X = fe448_mul(E, F);
    r.Y = fe448_mul(G, H);
    r.T = fe448_mul(E, H);
    r.Z = fe448_mul(F, G);
    return r;
}

point448 point448_scalar_mult(const point448& p, const std::uint8_t scalar[56],
                              int scalar_bits) {
    point448 result = point448_identity();
    for (int bit = scalar_bits - 1; bit >= 0; --bit) {
        result = point448_double(result);
        const point448 added = point448_add(result, p);
        const std::uint8_t value =
            static_cast<std::uint8_t>((scalar[bit / 8] >> (bit % 8)) & 1);
        result.X = fe448_select(added.X, result.X, value);
        result.Y = fe448_select(added.Y, result.Y, value);
        result.Z = fe448_select(added.Z, result.Z, value);
        result.T = fe448_select(added.T, result.T, value);
    }
    return result;
}

point448 point448_conditional_negate(const point448& p, std::uint8_t bit) {
    point448 r = p;
    r.X = fe448_select(fe448_neg(p.X), p.X, bit);
    r.T = fe448_select(fe448_neg(p.T), p.T, bit);
    return r;
}

bool point448_equal(const point448& a, const point448& b) {
    return fe448_is_equal(fe448_mul(a.X, b.Z), fe448_mul(b.X, a.Z)) &&
           fe448_is_equal(fe448_mul(a.Y, b.Z), fe448_mul(b.Y, a.Z));
}

bool point448_decode(const std::uint8_t bytes[57], point448& out) {
    std::uint8_t y_bytes[56];
    std::memcpy(y_bytes, bytes, 56);
    const std::uint8_t sign = static_cast<std::uint8_t>(bytes[56] >> 7);
    if (!fe448_bytes_are_canonical(y_bytes)) {
        return false;
    }
    const fe448 y = fe448_from_bytes(y_bytes);
    const fe448 y2 = fe448_sqr(y);
    const fe448 u = fe448_sub(y2, fe448_one());
    const fe448 v = fe448_sub(fe448_mul(fe448_d(), y2), fe448_one());

    const fe448 u3 = fe448_mul(fe448_sqr(u), u);
    const fe448 u5 = fe448_mul(u3, fe448_sqr(u));
    const fe448 v3 = fe448_mul(fe448_sqr(v), v);
    const fe448 w = fe448_pow(fe448_mul(u5, v3), kExponentPminus3over4);
    fe448 x = fe448_mul(fe448_mul(u3, v), w);

    const fe448 check = fe448_mul(v, fe448_sqr(x));
    if (!fe448_is_equal(check, u)) {
        return false;
    }
    if (fe448_is_zero(x) && sign != 0) {
        return false;
    }
    if (static_cast<std::uint8_t>(fe448_is_negative(x)) != sign) {
        x = fe448_neg(x);
    }
    out = point448_from_xy(x, y);
    return true;
}

std::array<std::uint8_t, 57> point448_encode(const point448& p) {
    const fe448 z_inv = fe448_invert(p.Z);
    const fe448 x = fe448_mul(p.X, z_inv);
    const fe448 y = fe448_mul(p.Y, z_inv);
    const std::array<std::uint8_t, 56> y_bytes = fe448_to_bytes(y);
    std::array<std::uint8_t, 57> out{};
    std::memcpy(out.data(), y_bytes.data(), 56);
    if (fe448_is_negative(x)) {
        out[56] = 0x80;
    }
    return out;
}

const point448& point448_base() {
    static const point448 value = [] {
        const fe448 x = fe_from_hex(kEd448BaseX, 56);
        const fe448 y = fe_from_hex(kEd448BaseY, 56);
        return point448_from_xy(x, y);
    }();
    return value;
}

bool scalar448_is_canonical(const std::uint8_t scalar[56]) {
    return bytes_less_than_order(scalar);
}

void scalar448_reduce(std::uint8_t out[56], const std::uint8_t* input,
                      std::size_t length) {
    scalar_to_bytes(reduce_bytes(input, length), out);
}

void scalar448_muladd(std::uint8_t out[56], const std::uint8_t a[56],
                      const std::uint8_t b[56], const std::uint8_t c[56]) {
    const scalar448 br = reduce_bytes(b, 56);
    const scalar448 cr = reduce_bytes(c, 56);
    scalar448 result{};
    for (int bit = 447; bit >= 0; --bit) {
        result = scalar_double_mod(result);
        const scalar448 with_b = scalar_add_mod(result, br);
        const std::uint8_t value =
            static_cast<std::uint8_t>((a[bit / 8] >> (bit % 8)) & 1);
        result = scalar_select(with_b, result, value);
    }
    result = scalar_add_mod(result, cr);
    scalar_to_bytes(result, out);
}

std::array<std::uint8_t, 56> x448_impl(const std::uint8_t scalar[56],
                                       const std::uint8_t u_coordinate[56]) {
    std::uint8_t clamped[56];
    std::memcpy(clamped, scalar, 56);
    clamped[0] &= 252;
    clamped[55] |= 128;

    const fe448 x1 = fe448_from_bytes(u_coordinate);

    fe448 x2 = fe448_one();
    fe448 z2 = fe448_zero();
    fe448 x3 = x1;
    fe448 z3 = fe448_one();
    std::uint8_t swap = 0;
    const fe448 a24 = fe448_from_u64(39081);

    for (int bit = 447; bit >= 0; --bit) {
        const std::uint8_t value =
            static_cast<std::uint8_t>((clamped[bit / 8] >> (bit % 8)) & 1);
        swap ^= value;
        fe448_cswap(x2, x3, swap);
        fe448_cswap(z2, z3, swap);
        swap = value;

        const fe448 A = fe448_add(x2, z2);
        const fe448 AA = fe448_sqr(A);
        const fe448 B = fe448_sub(x2, z2);
        const fe448 BB = fe448_sqr(B);
        const fe448 E = fe448_sub(AA, BB);
        const fe448 C = fe448_add(x3, z3);
        const fe448 D = fe448_sub(x3, z3);
        const fe448 DA = fe448_mul(D, A);
        const fe448 CB = fe448_mul(C, B);
        x3 = fe448_sqr(fe448_add(DA, CB));
        z3 = fe448_mul(x1, fe448_sqr(fe448_sub(DA, CB)));
        x2 = fe448_mul(AA, BB);
        z2 = fe448_mul(E, fe448_add(AA, fe448_mul(a24, E)));
    }
    fe448_cswap(x2, x3, swap);
    fe448_cswap(z2, z3, swap);

    return fe448_to_bytes(fe448_mul(x2, fe448_invert(z2)));
}

}  // namespace crypto_static_lib::detail
