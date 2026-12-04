#include <crypto_static_lib/ed25519.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <span>

#include <crypto_static_lib/sha2.h>

#include "curve25519_internal.h"
#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

std::array<std::uint8_t, 64> hash_seed(const ed25519_seed& seed) {
    sha512 hasher;
    hasher.update(seed);
    return hasher.finish();
}

detail::point25519 public_point_from_expanded(const std::uint8_t scalar[32]) {
    return detail::point25519_scalar_mult(detail::point25519_base(), scalar, 255);
}

}  // namespace

ed25519_public_key ed25519_public_key_from_seed(const ed25519_seed& seed) {
    std::array<std::uint8_t, 64> digest = hash_seed(seed);
    std::uint8_t scalar[32];
    std::memcpy(scalar, digest.data(), 32);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    const ed25519_public_key public_key =
        detail::point25519_encode(public_point_from_expanded(scalar));
    detail::secure_clear(digest.data(), digest.size());
    detail::secure_clear(scalar, sizeof(scalar));
    return public_key;
}

ed25519_signature ed25519_sign(const ed25519_seed& seed,
                               std::span<const std::uint8_t> message) {
    std::array<std::uint8_t, 64> digest = hash_seed(seed);

    std::uint8_t scalar[32];
    std::memcpy(scalar, digest.data(), 32);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;

    const ed25519_public_key public_key =
        detail::point25519_encode(public_point_from_expanded(scalar));

    sha512 nonce_hasher;
    nonce_hasher.update(std::span<const std::uint8_t>(digest.data() + 32, 32));
    nonce_hasher.update(message);
    const std::array<std::uint8_t, 64> nonce_hash = nonce_hasher.finish();

    std::uint8_t nonce[32];
    detail::scalar25519_reduce(nonce, nonce_hash.data(), nonce_hash.size());

    std::array<std::uint8_t, 32> R{};
    {
        const detail::point25519 R_point =
            detail::point25519_scalar_mult(detail::point25519_base(), nonce, 255);
        R = detail::point25519_encode(R_point);
    }

    sha512 challenge_hasher;
    challenge_hasher.update(R);
    challenge_hasher.update(public_key);
    challenge_hasher.update(message);
    const std::array<std::uint8_t, 64> challenge_hash = challenge_hasher.finish();

    std::uint8_t challenge[32];
    detail::scalar25519_reduce(challenge, challenge_hash.data(), challenge_hash.size());

    ed25519_signature signature{};
    std::memcpy(signature.data(), R.data(), 32);
    detail::scalar25519_muladd(signature.data() + 32, challenge, scalar, nonce);

    detail::secure_clear(digest.data(), digest.size());
    detail::secure_clear(scalar, sizeof(scalar));
    detail::secure_clear(nonce, sizeof(nonce));
    detail::secure_clear(challenge, sizeof(challenge));
    return signature;
}

bool ed25519_verify(const ed25519_public_key& public_key,
                    std::span<const std::uint8_t> message,
                    const ed25519_signature& signature) {
    std::array<std::uint8_t, 32> S{};
    std::memcpy(S.data(), signature.data() + 32, 32);
    if (!detail::scalar25519_is_canonical(S.data())) {
        return false;
    }

    std::array<std::uint8_t, 32> R_bytes{};
    std::memcpy(R_bytes.data(), signature.data(), 32);

    detail::point25519 A_point{};
    detail::point25519 R_point{};
    if (!detail::point25519_decode(public_key.data(), A_point) ||
        !detail::point25519_decode(R_bytes.data(), R_point)) {
        return false;
    }

    sha512 challenge_hasher;
    challenge_hasher.update(R_bytes);
    challenge_hasher.update(public_key);
    challenge_hasher.update(message);
    const std::array<std::uint8_t, 64> challenge_hash = challenge_hasher.finish();

    std::uint8_t challenge[32];
    detail::scalar25519_reduce(challenge, challenge_hash.data(), challenge_hash.size());

    const detail::point25519 left =
        detail::point25519_scalar_mult(detail::point25519_base(), S.data(), 255);
    const detail::point25519 kA =
        detail::point25519_scalar_mult(A_point, challenge, 255);
    const detail::point25519 right = detail::point25519_add(R_point, kA);

    const auto left_encoding = detail::point25519_encode(left);
    const auto right_encoding = detail::point25519_encode(right);
    bool equal = true;
    for (std::size_t i = 0; i < left_encoding.size(); ++i) {
        equal = equal && (left_encoding[i] == right_encoding[i]);
    }
    return equal;
}

}  // namespace crypto_static_lib
