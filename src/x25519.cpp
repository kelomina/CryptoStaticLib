#include <crypto_static_lib/x25519.h>

#include <array>
#include <cstdint>

#include "curve25519_internal.h"

namespace crypto_static_lib {

x25519_key x25519_public_key(const x25519_key& secret) {
    const x25519_key base = {9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                             0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    return detail::x25519_impl(secret.data(), base.data());
}

x25519_key x25519(const x25519_key& secret, const x25519_key& peer_public_key) {
    const x25519_key shared = detail::x25519_impl(secret.data(), peer_public_key.data());
    std::uint8_t accumulator = 0;
    for (std::uint8_t byte : shared) {
        accumulator = static_cast<std::uint8_t>(accumulator | byte);
    }
    if (accumulator == 0) {
        throw crypto_error("X25519 shared secret is all zero");
    }
    return shared;
}

}  // namespace crypto_static_lib
