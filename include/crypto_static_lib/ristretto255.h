#pragma once

#include <array>
#include <cstdint>
#include <span>

#include <crypto_static_lib/error.h>

namespace crypto_static_lib {

using ristretto255_element = std::array<std::uint8_t, 32>;
using ristretto255_scalar = std::array<std::uint8_t, 32>;

ristretto255_element ristretto255_identity();
ristretto255_element ristretto255_generator();

/// Canonical decoding (RFC 9496 section 4.3.1); throws crypto_error when invalid.
ristretto255_element ristretto255_decode(std::span<const std::uint8_t, 32> encoding);

ristretto255_element ristretto255_add(const ristretto255_element& a,
                                      const ristretto255_element& b);
ristretto255_element ristretto255_subtract(const ristretto255_element& a,
                                           const ristretto255_element& b);
ristretto255_element ristretto255_negate(const ristretto255_element& element);
ristretto255_element ristretto255_scalar_mult(const ristretto255_scalar& scalar,
                                              const ristretto255_element& element);
ristretto255_element ristretto255_scalar_mult_base(const ristretto255_scalar& scalar);

/// Element derivation from a 64-byte uniform string (RFC 9496 section 4.3.4).
ristretto255_element ristretto255_from_uniform(std::span<const std::uint8_t, 64> uniform);

bool ristretto255_equal(const ristretto255_element& a, const ristretto255_element& b);

}  // namespace crypto_static_lib
