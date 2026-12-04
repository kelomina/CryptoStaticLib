#include <crypto_static_lib/decaf448.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <crypto_static_lib/error.h>

#include "curve448_internal.h"

namespace crypto_static_lib {
namespace {

using detail::fe448;
using detail::point448;
using detail::sqrt_ratio448;

point448 decode_or_throw(const decaf448_element& encoding) {
    const std::uint8_t* bytes = encoding.data();
    if (!detail::fe448_bytes_are_canonical(bytes)) {
        throw crypto_error("decaf448: non-canonical encoding");
    }
    const fe448 s = detail::fe448_from_bytes(bytes);
    if (detail::fe448_is_negative(s)) {
        throw crypto_error("decaf448: negative encoding");
    }

    const fe448 ss = detail::fe448_sqr(s);
    const fe448 u1 = detail::fe448_add(detail::fe448_one(), ss);
    const fe448 d = detail::fe448_d();
    const fe448 four = detail::fe448_from_u64(4);
    const fe448 u2 = detail::fe448_sub(
        detail::fe448_sqr(u1),
        detail::fe448_mul(four, detail::fe448_mul(d, ss)));

    const sqrt_ratio448 sr = detail::fe448_sqrt_ratio_m1(
        detail::fe448_one(),
        detail::fe448_mul(u2, detail::fe448_sqr(u1)));
    if (!sr.was_square) {
        throw crypto_error("decaf448: non-square encoding");
    }

    const fe448 two = detail::fe448_from_u64(2);
    const fe448 u3 = detail::fe448_abs(detail::fe448_mul(
        detail::fe448_mul(two, detail::fe448_mul(s, detail::fe448_mul(sr.r, u1))),
        detail::fe448_sqrt_minus_d()));

    const fe448 x = detail::fe448_mul(
        detail::fe448_mul(u3, detail::fe448_mul(sr.r, u2)),
        detail::fe448_invsqrt_minus_d());
    const fe448 y = detail::fe448_mul(
        detail::fe448_mul(detail::fe448_sub(detail::fe448_one(), ss), sr.r), u1);
    const fe448 t = detail::fe448_mul(x, y);
    (void)t;

    return detail::point448_from_xy(x, y);
}

decaf448_element encode_point(const point448& p) {
    const fe448& x0 = p.X;
    const fe448& y0 = p.Y;
    const fe448& z0 = p.Z;
    const fe448& t0 = p.T;
    (void)y0;

    const fe448 u1 = detail::fe448_mul(detail::fe448_add(x0, t0),
                                       detail::fe448_sub(x0, t0));
    const sqrt_ratio448 sr = detail::fe448_sqrt_ratio_m1(
        detail::fe448_one(),
        detail::fe448_mul(detail::fe448_mul(u1, detail::fe448_one_minus_d()),
                          detail::fe448_sqr(x0)));
    const fe448 invsqrt = sr.r;

    const fe448 ratio = detail::fe448_abs(
        detail::fe448_mul(detail::fe448_mul(invsqrt, u1), detail::fe448_sqrt_minus_d()));
    const fe448 u2 = detail::fe448_sub(
        detail::fe448_mul(detail::fe448_mul(detail::fe448_invsqrt_minus_d(), ratio), z0),
        t0);
    const fe448 s = detail::fe448_abs(detail::fe448_mul(
        detail::fe448_mul(detail::fe448_mul(detail::fe448_one_minus_d(), invsqrt), x0),
        u2));
    return detail::fe448_to_bytes(s);
}

point448 map_to_curve(const std::uint8_t input[56]) {
    const fe448 t = detail::fe448_from_bytes(input);

    const fe448 r = detail::fe448_neg(detail::fe448_sqr(t));
    const fe448 d = detail::fe448_d();
    const fe448 u0 = detail::fe448_mul(d, detail::fe448_sub(r, detail::fe448_one()));
    const fe448 u1 = detail::fe448_mul(detail::fe448_add(u0, detail::fe448_one()),
                                       detail::fe448_sub(u0, r));

    const sqrt_ratio448 sr = detail::fe448_sqrt_ratio_m1(
        detail::fe448_one_minus_two_d(),
        detail::fe448_mul(detail::fe448_add(r, detail::fe448_one()), u1));
    const std::uint8_t was_square = static_cast<std::uint8_t>(sr.was_square);
    const fe448 v_prime = detail::fe448_select(
        sr.r, detail::fe448_mul(t, sr.r), was_square);
    const fe448 sgn = detail::fe448_select(
        detail::fe448_one(), detail::fe448_neg(detail::fe448_one()), was_square);

    const fe448 s = detail::fe448_mul(v_prime, detail::fe448_add(r, detail::fe448_one()));

    const fe448 two = detail::fe448_from_u64(2);
    const fe448 w0 = detail::fe448_mul(two, detail::fe448_abs(s));
    const fe448 s_sqr = detail::fe448_sqr(s);
    const fe448 w1 = detail::fe448_add(s_sqr, detail::fe448_one());
    const fe448 w2 = detail::fe448_sub(s_sqr, detail::fe448_one());
    const fe448 w3 = detail::fe448_add(
        detail::fe448_mul(
            detail::fe448_mul(detail::fe448_mul(v_prime, s), detail::fe448_sub(r, detail::fe448_one())),
            detail::fe448_one_minus_two_d()),
        sgn);

    point448 p{};
    p.X = detail::fe448_mul(w0, w3);
    p.Y = detail::fe448_mul(w2, w1);
    p.Z = detail::fe448_mul(w1, w3);
    p.T = detail::fe448_mul(w0, w2);
    return p;
}

std::array<std::uint8_t, 56> reduce_scalar(const decaf448_scalar& scalar) {
    std::array<std::uint8_t, 56> reduced{};
    detail::scalar448_reduce(reduced.data(), scalar.data(), 56);
    return reduced;
}

}  // namespace

decaf448_element decaf448_identity() {
    return encode_point(detail::point448_identity());
}

decaf448_element decaf448_generator() {
    return encode_point(detail::point448_double(detail::point448_base()));
}

decaf448_element decaf448_decode(std::span<const std::uint8_t, 56> encoding) {
    decaf448_element element{};
    std::memcpy(element.data(), encoding.data(), 56);
    return encode_point(decode_or_throw(element));
}

decaf448_element decaf448_add(const decaf448_element& a, const decaf448_element& b) {
    const point448 pa = decode_or_throw(a);
    const point448 pb = decode_or_throw(b);
    return encode_point(detail::point448_add(pa, pb));
}

decaf448_element decaf448_subtract(const decaf448_element& a, const decaf448_element& b) {
    const point448 pa = decode_or_throw(a);
    const point448 pb = decode_or_throw(b);
    return encode_point(detail::point448_add(pa, detail::point448_conditional_negate(pb, 1)));
}

decaf448_element decaf448_negate(const decaf448_element& element) {
    const point448 p = decode_or_throw(element);
    return encode_point(detail::point448_conditional_negate(p, 1));
}

decaf448_element decaf448_scalar_mult(const decaf448_scalar& scalar,
                                      const decaf448_element& element) {
    const point448 p = decode_or_throw(element);
    const auto reduced = reduce_scalar(scalar);
    return encode_point(detail::point448_scalar_mult(p, reduced.data(), 448));
}

decaf448_element decaf448_scalar_mult_base(const decaf448_scalar& scalar) {
    const auto reduced = reduce_scalar(scalar);
    const point448 base = detail::point448_double(detail::point448_base());
    return encode_point(detail::point448_scalar_mult(base, reduced.data(), 448));
}

decaf448_element decaf448_from_uniform(std::span<const std::uint8_t, 112> uniform) {
    const point448 p1 = map_to_curve(uniform.data());
    const point448 p2 = map_to_curve(uniform.data() + 56);
    return encode_point(detail::point448_add(p1, p2));
}

bool decaf448_equal(const decaf448_element& a, const decaf448_element& b) {
    return std::memcmp(a.data(), b.data(), 56) == 0;
}

}  // namespace crypto_static_lib
