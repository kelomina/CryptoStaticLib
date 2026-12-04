#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace crypto_static_lib::detail {

inline constexpr std::size_t kFe25519Limbs = 16;
inline constexpr std::size_t kPoint25519Bytes = 32;
inline constexpr std::size_t kScalar25519Bytes = 32;

struct fe25519 {
    std::uint16_t v[kFe25519Limbs];
};

struct point25519 {
    fe25519 X;
    fe25519 Y;
    fe25519 Z;
    fe25519 T;
};

struct sqrt_ratio25519 {
    bool was_square;
    fe25519 r;
};

fe25519 fe25519_zero();
fe25519 fe25519_one();
fe25519 fe25519_from_u64(std::uint64_t value);
fe25519 fe25519_from_bytes(const std::uint8_t bytes[32]);
std::array<std::uint8_t, 32> fe25519_to_bytes(const fe25519& value);
bool fe25519_bytes_are_canonical(const std::uint8_t bytes[32]);

fe25519 fe25519_add(const fe25519& a, const fe25519& b);
fe25519 fe25519_sub(const fe25519& a, const fe25519& b);
fe25519 fe25519_neg(const fe25519& a);
fe25519 fe25519_mul(const fe25519& a, const fe25519& b);
fe25519 fe25519_sqr(const fe25519& a);
fe25519 fe25519_pow(const fe25519& a, const std::uint8_t exponent_le[32]);
fe25519 fe25519_invert(const fe25519& a);
bool fe25519_is_zero(const fe25519& a);
bool fe25519_is_negative(const fe25519& a);
bool fe25519_is_equal(const fe25519& a, const fe25519& b);
fe25519 fe25519_abs(const fe25519& a);
fe25519 fe25519_select(const fe25519& a, const fe25519& b, std::uint8_t bit);
void fe25519_cswap(fe25519& a, fe25519& b, std::uint8_t bit);

sqrt_ratio25519 fe25519_sqrt_ratio_m1(const fe25519& u, const fe25519& v);

const fe25519& fe25519_d();
const fe25519& fe25519_sqrt_m1();
const fe25519& fe25519_sqrt_ad_minus_one();
const fe25519& fe25519_invsqrt_a_minus_d();
const fe25519& fe25519_one_minus_d_sq();
const fe25519& fe25519_d_minus_one_sq();

point25519 point25519_identity();
const point25519& point25519_base();
point25519 point25519_from_xy(const fe25519& x, const fe25519& y);
point25519 point25519_add(const point25519& a, const point25519& b);
point25519 point25519_double(const point25519& a);
point25519 point25519_scalar_mult(const point25519& p, const std::uint8_t scalar[32],
                                  int scalar_bits);
point25519 point25519_conditional_negate(const point25519& p, std::uint8_t bit);
bool point25519_equal(const point25519& a, const point25519& b);
bool point25519_decode(const std::uint8_t bytes[32], point25519& out);
std::array<std::uint8_t, 32> point25519_encode(const point25519& p);

bool scalar25519_is_canonical(const std::uint8_t scalar[32]);
void scalar25519_reduce(std::uint8_t out[32], const std::uint8_t* input, std::size_t length);
void scalar25519_muladd(std::uint8_t out[32], const std::uint8_t a[32],
                        const std::uint8_t b[32], const std::uint8_t c[32]);

std::array<std::uint8_t, 32> x25519_impl(const std::uint8_t scalar[32],
                                         const std::uint8_t u_coordinate[32]);

}  // namespace crypto_static_lib::detail
