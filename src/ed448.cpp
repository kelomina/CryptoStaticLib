#include <crypto_static_lib/ed448.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

#include <crypto_static_lib/sha3.h>

#include "curve448_internal.h"
#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

std::vector<std::uint8_t> make_dom4(std::span<const std::uint8_t> context) {
    if (context.size() > 255) {
        throw std::invalid_argument("Ed448 context exceeds 255 bytes");
    }
    std::vector<std::uint8_t> dom;
    dom.reserve(8 + 2 + context.size());
    const char prefix[] = "SigEd448";
    dom.insert(dom.end(), prefix, prefix + 8);
    dom.push_back(0x00);
    dom.push_back(static_cast<std::uint8_t>(context.size()));
    dom.insert(dom.end(), context.begin(), context.end());
    return dom;
}

std::array<std::uint8_t, 114> shake_digest(std::span<const std::uint8_t> first,
                                           std::span<const std::uint8_t> second,
                                           std::span<const std::uint8_t> third) {
    shake256 hasher;
    hasher.update(first);
    if (!second.empty()) {
        hasher.update(second);
    }
    hasher.update(third);
    const std::vector<std::uint8_t> digest = hasher.squeeze(114);
    std::array<std::uint8_t, 114> out{};
    std::memcpy(out.data(), digest.data(), 114);
    return out;
}

void prune_scalar(std::uint8_t scalar[57]) {
    scalar[0] &= 0xfc;
    scalar[56] = 0;
    scalar[55] |= 0x80;
}

detail::point448 public_point(const std::uint8_t scalar[57]) {
    return detail::point448_scalar_mult(detail::point448_base(), scalar, 448);
}

}  // namespace

ed448_public_key ed448_public_key_from_seed(const ed448_seed& seed) {
    shake256 hasher;
    hasher.update(seed);
    const std::vector<std::uint8_t> digest = hasher.squeeze(114);

    std::uint8_t scalar[57];
    std::memcpy(scalar, digest.data(), 57);
    prune_scalar(scalar);
    const ed448_public_key public_key = detail::point448_encode(public_point(scalar));
    detail::secure_clear(scalar, sizeof(scalar));
    return public_key;
}

ed448_signature ed448_sign(const ed448_seed& seed,
                           std::span<const std::uint8_t> message,
                           std::span<const std::uint8_t> context) {
    const std::vector<std::uint8_t> dom = make_dom4(context);
    shake256 key_hasher;
    key_hasher.update(seed);
    const std::vector<std::uint8_t> digest = key_hasher.squeeze(114);

    std::uint8_t scalar[57];
    std::memcpy(scalar, digest.data(), 57);
    prune_scalar(scalar);
    const ed448_public_key public_key = detail::point448_encode(public_point(scalar));

    const std::span<const std::uint8_t> prefix(digest.data() + 57, 57);
    const std::array<std::uint8_t, 114> nonce_hash = shake_digest(dom, prefix, message);
    std::uint8_t nonce[56];
    detail::scalar448_reduce(nonce, nonce_hash.data(), nonce_hash.size());

    std::array<std::uint8_t, 57> R{};
    R = detail::point448_encode(public_point(nonce));

    shake256 challenge_hasher;
    challenge_hasher.update(dom);
    challenge_hasher.update(R);
    challenge_hasher.update(public_key);
    challenge_hasher.update(message);
    const std::vector<std::uint8_t> challenge_digest = challenge_hasher.squeeze(114);
    std::uint8_t challenge[56];
    detail::scalar448_reduce(challenge, challenge_digest.data(), challenge_digest.size());

    ed448_signature signature{};
    std::memcpy(signature.data(), R.data(), 57);
    detail::scalar448_muladd(signature.data() + 57, challenge, scalar, nonce);

    detail::secure_clear(scalar, sizeof(scalar));
    detail::secure_clear(nonce, sizeof(nonce));
    detail::secure_clear(challenge, sizeof(challenge));
    return signature;
}

bool ed448_verify(const ed448_public_key& public_key,
                  std::span<const std::uint8_t> message,
                  const ed448_signature& signature,
                  std::span<const std::uint8_t> context) {
    const std::vector<std::uint8_t> dom = make_dom4(context);

    // RFC 8032 section 5.2.7: S is a 57-byte little-endian integer and MUST be
    // < L; since L < 2^446, any nonzero value in the last octet is out of range.
    if (signature[113] != 0) {
        return false;
    }
    std::array<std::uint8_t, 56> S{};
    std::memcpy(S.data(), signature.data() + 57, 56);
    if (!detail::scalar448_is_canonical(S.data())) {
        return false;
    }

    std::array<std::uint8_t, 57> R_bytes{};
    std::memcpy(R_bytes.data(), signature.data(), 57);

    detail::point448 A_point{};
    detail::point448 R_point{};
    if (!detail::point448_decode(public_key.data(), A_point) ||
        !detail::point448_decode(R_bytes.data(), R_point)) {
        return false;
    }

    shake256 challenge_hasher;
    challenge_hasher.update(dom);
    challenge_hasher.update(R_bytes);
    challenge_hasher.update(public_key);
    challenge_hasher.update(message);
    const std::vector<std::uint8_t> challenge_digest = challenge_hasher.squeeze(114);
    std::uint8_t challenge[56];
    detail::scalar448_reduce(challenge, challenge_digest.data(), challenge_digest.size());

    const detail::point448 left =
        detail::point448_scalar_mult(detail::point448_base(), S.data(), 448);
    const detail::point448 kA =
        detail::point448_scalar_mult(A_point, challenge, 448);
    const detail::point448 right = detail::point448_add(R_point, kA);

    const auto left_encoding = detail::point448_encode(left);
    const auto right_encoding = detail::point448_encode(right);
    bool equal = true;
    for (std::size_t i = 0; i < left_encoding.size(); ++i) {
        equal = equal && (left_encoding[i] == right_encoding[i]);
    }
    return equal;
}

}  // namespace crypto_static_lib
