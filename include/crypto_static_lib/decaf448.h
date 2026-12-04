#pragma once

#include <array>
#include <cstdint>
#include <span>

#include <crypto_static_lib/error.h>

namespace crypto_static_lib {

using decaf448_element = std::array<std::uint8_t, 56>;
using decaf448_scalar = std::array<std::uint8_t, 56>;

decaf448_element decaf448_identity();
decaf448_element decaf448_generator();

/// Canonical decoding (RFC 9496 section 5.3.1); throws crypto_error when invalid.
decaf448_element decaf448_decode(std::span<const std::uint8_t, 56> encoding);

decaf448_element decaf448_add(const decaf448_element& a, const decaf448_element& b);
decaf448_element decaf448_subtract(const decaf448_element& a, const decaf448_element& b);
decaf448_element decaf448_negate(const decaf448_element& element);
decaf448_element decaf448_scalar_mult(const decaf448_scalar& scalar,
                                      const decaf448_element& element);
decaf448_element decaf448_scalar_mult_base(const decaf448_scalar& scalar);

/// Element derivation from a 112-byte uniform string (RFC 9496 section 5.3.4).
decaf448_element decaf448_from_uniform(std::span<const std::uint8_t, 112> uniform);

bool decaf448_equal(const decaf448_element& a, const decaf448_element& b);

}  // namespace crypto_static_lib
