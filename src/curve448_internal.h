#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace crypto_static_lib::detail {

inline constexpr std::size_t kFe448Limbs = 16;

struct fe448 {
    std::uint32_t v[kFe448Limbs];
};

struct point448 {
    fe448 X;
    fe448 Y;
    fe448 Z;
    fe448 T;
};

struct sqrt_ratio448 {
    bool was_square;
    fe448 r;
};

fe448 fe448_zero();
fe448 fe448_one();
fe448 fe448_from_u64(std::uint64_t value);
fe448 fe448_from_bytes(const std::uint8_t bytes[56]);
std::array<std::uint8_t, 56> fe448_to_bytes(const fe448& value);
bool fe448_bytes_are_canonical(const std::uint8_t bytes[56]);

fe448 fe448_add(const fe448& a, const fe448& b);
fe448 fe448_sub(const fe448& a, const fe448& b);
fe448 fe448_neg(const fe448& a);
fe448 fe448_mul(const fe448& a, const fe448& b);
fe448 fe448_sqr(const fe448& a);
fe448 fe448_pow(const fe448& a, const std::uint8_t exponent_le[56]);
fe448 fe448_invert(const fe448& a);
bool fe448_is_zero(const fe448& a);
bool fe448_is_negative(const fe448& a);
bool fe448_is_equal(const fe448& a, const fe448& b);
fe448 fe448_abs(const fe448& a);
fe448 fe448_select(const fe448& a, const fe448& b, std::uint8_t bit);
void fe448_cswap(fe448& a, fe448& b, std::uint8_t bit);

sqrt_ratio448 fe448_sqrt_ratio_m1(const fe448& u, const fe448& v);

const fe448& fe448_d();
const fe448& fe448_sqrt_minus_d();
const fe448& fe448_invsqrt_minus_d();
const fe448& fe448_one_minus_d();
const fe448& fe448_one_minus_two_d();

point448 point448_identity();
const point448& point448_base();
point448 point448_from_xy(const fe448& x, const fe448& y);
point448 point448_add(const point448& a, const point448& b);
point448 point448_double(const point448& a);
point448 point448_scalar_mult(const point448& p, const std::uint8_t scalar[56],
                              int scalar_bits);
point448 point448_conditional_negate(const point448& p, std::uint8_t bit);
bool point448_equal(const point448& a, const point448& b);
bool point448_decode(const std::uint8_t bytes[57], point448& out);
std::array<std::uint8_t, 57> point448_encode(const point448& p);

bool scalar448_is_canonical(const std::uint8_t scalar[56]);
void scalar448_reduce(std::uint8_t out[56], const std::uint8_t* input, std::size_t length);
void scalar448_muladd(std::uint8_t out[56], const std::uint8_t a[56],
                      const std::uint8_t b[56], const std::uint8_t c[56]);

std::array<std::uint8_t, 56> x448_impl(const std::uint8_t scalar[56],
                                       const std::uint8_t u_coordinate[56]);

}  // namespace crypto_static_lib::detail
