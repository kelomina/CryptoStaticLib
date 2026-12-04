#include <crypto_static_lib/x448.h>

#include <cstdint>

#include "curve448_internal.h"

namespace crypto_static_lib {

x448_key x448_public_key(const x448_key& secret) {
    x448_key base{};
    base[0] = 5;
    return detail::x448_impl(secret.data(), base.data());
}

x448_key x448(const x448_key& secret, const x448_key& peer_public_key) {
    const x448_key shared = detail::x448_impl(secret.data(), peer_public_key.data());
    std::uint8_t accumulator = 0;
    for (std::uint8_t byte : shared) {
        accumulator = static_cast<std::uint8_t>(accumulator | byte);
    }
    if (accumulator == 0) {
        throw crypto_error("X448 shared secret is all zero");
    }
    return shared;
}

}  // namespace crypto_static_lib
