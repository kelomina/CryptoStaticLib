#include <crypto_static_lib/ristretto255.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <crypto_static_lib/error.h>

#include "curve25519_internal.h"

namespace crypto_static_lib {
namespace {

using detail::fe25519;
using detail::point25519;
using detail::sqrt_ratio25519;

point25519 decode_or_throw(const ristretto255_element& encoding) {
    const std::uint8_t* bytes = encoding.data();
    if (!detail::fe25519_bytes_are_canonical(bytes)) {
        throw crypto_error("ristretto255: non-canonical encoding");
    }
    const fe25519 s = detail::fe25519_from_bytes(bytes);
    if (detail::fe25519_is_negative(s)) {
        throw crypto_error("ristretto255: negative encoding");
    }

    const fe25519 ss = detail::fe25519_sqr(s);
    const fe25519 u1 = detail::fe25519_sub(detail::fe25519_one(), ss);
    const fe25519 u2 = detail::fe25519_add(detail::fe25519_one(), ss);
    const fe25519 u2_sqr = detail::fe25519_sqr(u2);

    const fe25519 d = detail::fe25519_d();
    const fe25519 v = detail::fe25519_sub(
        detail::fe25519_neg(detail::fe25519_mul(d, detail::fe25519_sqr(u1))), u2_sqr);

    const sqrt_ratio25519 sr =
        detail::fe25519_sqrt_ratio_m1(detail::fe25519_one(),
                                      detail::fe25519_mul(v, u2_sqr));
    if (!sr.was_square) {
        throw crypto_error("ristretto255: non-square encoding");
    }

    const fe25519 den_x = detail::fe25519_mul(sr.r, u2);
    const fe25519 den_y = detail::fe25519_mul(detail::fe25519_mul(sr.r, den_x), v);

    const fe25519 two = detail::fe25519_from_u64(2);
    const fe25519 x = detail::fe25519_abs(
        detail::fe25519_mul(two, detail::fe25519_mul(s, den_x)));
    const fe25519 y = detail::fe25519_mul(u1, den_y);
    const fe25519 t = detail::fe25519_mul(x, y);

    if (detail::fe25519_is_negative(t) || detail::fe25519_is_zero(y)) {
        throw crypto_error("ristretto255: invalid encoding");
    }
    return detail::point25519_from_xy(x, y);
}

ristretto255_element encode_point(const point25519& p) {
    const fe25519& x0 = p.X;
    const fe25519& y0 = p.Y;
    const fe25519& z0 = p.Z;
    const fe25519& t0 = p.T;

    const fe25519 u1 = detail::fe25519_mul(detail::fe25519_add(z0, y0),
                                           detail::fe25519_sub(z0, y0));
    const fe25519 u2 = detail::fe25519_mul(x0, y0);

    const sqrt_ratio25519 sr = detail::fe25519_sqrt_ratio_m1(
        detail::fe25519_one(),
        detail::fe25519_mul(u1, detail::fe25519_sqr(u2)));
    const fe25519 invsqrt = sr.r;

    const fe25519 den1 = detail::fe25519_mul(invsqrt, u1);
    const fe25519 den2 = detail::fe25519_mul(invsqrt, u2);
    const fe25519 z_inv = detail::fe25519_mul(detail::fe25519_mul(den1, den2), t0);

    const fe25519 ix0 = detail::fe25519_mul(x0, detail::fe25519_sqrt_m1());
    const fe25519 iy0 = detail::fe25519_mul(y0, detail::fe25519_sqrt_m1());
    const fe25519 enchanted =
        detail::fe25519_mul(den1, detail::fe25519_invsqrt_a_minus_d());

    const std::uint8_t rotate =
        static_cast<std::uint8_t>(detail::fe25519_is_negative(
            detail::fe25519_mul(t0, z_inv)));
    fe25519 x = detail::fe25519_select(iy0, x0, rotate);
    fe25519 y = detail::fe25519_select(ix0, y0, rotate);
    const fe25519& z = z0;
    const fe25519 den_inv = detail::fe25519_select(enchanted, den2, rotate);

    const std::uint8_t y_flip = static_cast<std::uint8_t>(
        detail::fe25519_is_negative(detail::fe25519_mul(x, z_inv)));
    y = detail::fe25519_select(detail::fe25519_neg(y), y, y_flip);

    const fe25519 s = detail::fe25519_abs(
        detail::fe25519_mul(den_inv, detail::fe25519_sub(z, y)));
    return detail::fe25519_to_bytes(s);
}

point25519 map_to_curve(std::span<const std::uint8_t, 32> input) {
    std::uint8_t bytes[32];
    std::memcpy(bytes, input.data(), 32);
    bytes[31] &= 0x7f;
    const fe25519 t = detail::fe25519_from_bytes(bytes);

    const fe25519 r =
        detail::fe25519_mul(detail::fe25519_sqrt_m1(), detail::fe25519_sqr(t));
    const fe25519 u = detail::fe25519_mul(detail::fe25519_add(r, detail::fe25519_one()),
                                          detail::fe25519_one_minus_d_sq());
    const fe25519 d = detail::fe25519_d();
    const fe25519 v = detail::fe25519_mul(
        detail::fe25519_sub(detail::fe25519_neg(detail::fe25519_one()),
                            detail::fe25519_mul(r, d)),
        detail::fe25519_add(r, d));

    const sqrt_ratio25519 sr = detail::fe25519_sqrt_ratio_m1(u, v);
    const fe25519 s_prime =
        detail::fe25519_neg(detail::fe25519_abs(detail::fe25519_mul(sr.r, t)));
    const fe25519 s = detail::fe25519_select(sr.r, s_prime,
                                             static_cast<std::uint8_t>(sr.was_square));
    const fe25519 c = detail::fe25519_select(detail::fe25519_neg(detail::fe25519_one()),
                                             r, static_cast<std::uint8_t>(sr.was_square));

    const fe25519 n = detail::fe25519_sub(
        detail::fe25519_mul(detail::fe25519_mul(c, detail::fe25519_sub(r, detail::fe25519_one())),
                            detail::fe25519_d_minus_one_sq()),
        v);

    const fe25519 two = detail::fe25519_from_u64(2);
    const fe25519 w0 = detail::fe25519_mul(two, detail::fe25519_mul(s, v));
    const fe25519 w1 = detail::fe25519_mul(n, detail::fe25519_sqrt_ad_minus_one());
    const fe25519 w2 = detail::fe25519_sub(detail::fe25519_one(), detail::fe25519_sqr(s));
    const fe25519 w3 = detail::fe25519_add(detail::fe25519_one(), detail::fe25519_sqr(s));

    point25519 p{};
    p.X = detail::fe25519_mul(w0, w3);
    p.Y = detail::fe25519_mul(w2, w1);
    p.Z = detail::fe25519_mul(w1, w3);
    p.T = detail::fe25519_mul(w0, w2);
    return p;
}

std::array<std::uint8_t, 32> reduce_scalar(const ristretto255_scalar& scalar) {
    std::array<std::uint8_t, 32> reduced{};
    detail::scalar25519_reduce(reduced.data(), scalar.data(), 32);
    return reduced;
}

}  // namespace

ristretto255_element ristretto255_identity() {
    return encode_point(detail::point25519_identity());
}

ristretto255_element ristretto255_generator() {
    return encode_point(detail::point25519_base());
}

ristretto255_element ristretto255_decode(std::span<const std::uint8_t, 32> encoding) {
    ristretto255_element element{};
    std::memcpy(element.data(), encoding.data(), 32);
    return encode_point(decode_or_throw(element));
}

ristretto255_element ristretto255_add(const ristretto255_element& a,
                                      const ristretto255_element& b) {
    const point25519 pa = decode_or_throw(a);
    const point25519 pb = decode_or_throw(b);
    return encode_point(detail::point25519_add(pa, pb));
}

ristretto255_element ristretto255_subtract(const ristretto255_element& a,
                                           const ristretto255_element& b) {
    const point25519 pa = decode_or_throw(a);
    const point25519 pb = decode_or_throw(b);
    return encode_point(detail::point25519_add(pa, detail::point25519_conditional_negate(pb, 1)));
}

ristretto255_element ristretto255_negate(const ristretto255_element& element) {
    const point25519 p = decode_or_throw(element);
    return encode_point(detail::point25519_conditional_negate(p, 1));
}

ristretto255_element ristretto255_scalar_mult(const ristretto255_scalar& scalar,
                                              const ristretto255_element& element) {
    const point25519 p = decode_or_throw(element);
    const auto reduced = reduce_scalar(scalar);
    return encode_point(detail::point25519_scalar_mult(p, reduced.data(), 256));
}

ristretto255_element ristretto255_scalar_mult_base(const ristretto255_scalar& scalar) {
    const auto reduced = reduce_scalar(scalar);
    return encode_point(
        detail::point25519_scalar_mult(detail::point25519_base(), reduced.data(), 256));
}

ristretto255_element ristretto255_from_uniform(std::span<const std::uint8_t, 64> uniform) {
    const std::array<std::uint8_t, 32> first = [&] {
        std::array<std::uint8_t, 32> out{};
        std::memcpy(out.data(), uniform.data(), 32);
        return out;
    }();
    const std::array<std::uint8_t, 32> second = [&] {
        std::array<std::uint8_t, 32> out{};
        std::memcpy(out.data(), uniform.data() + 32, 32);
        return out;
    }();
    const point25519 p1 = map_to_curve(first);
    const point25519 p2 = map_to_curve(second);
    return encode_point(detail::point25519_add(p1, p2));
}

bool ristretto255_equal(const ristretto255_element& a, const ristretto255_element& b) {
    return std::memcmp(a.data(), b.data(), 32) == 0;
}

}  // namespace crypto_static_lib
