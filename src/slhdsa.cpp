#include <crypto_static_lib/slhdsa.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <type_traits>

#include <crypto_static_lib/mac.h>
#include <crypto_static_lib/sha2.h>
#include <crypto_static_lib/sha3.h>

#include "byte_order.h"
#include "secure_clear.h"

namespace crypto_static_lib {
namespace {

enum class family { sha2, shake };

struct instance {
    family kind;
    std::size_t n;
    std::size_t h;
    std::size_t d;
    std::size_t hp;
    std::size_t a;
    std::size_t k;
    std::size_t m;

    constexpr std::size_t len() const noexcept { return 2 * n + 3; }
    constexpr std::size_t fors_bytes() const noexcept { return k * (a + 1) * n; }
    constexpr std::size_t sig_bytes() const noexcept {
        return (1 + k * (a + 1) + h + d * len()) * n;
    }
};

constexpr std::size_t kMaxN = 32;
constexpr std::size_t kMaxLen = 67;
constexpr std::size_t kMaxHp = 9;
constexpr std::size_t kMaxK = 35;
constexpr std::size_t kMaxM = 49;

// Order matches slhdsa_parameter_set.
constexpr std::array<instance, 12> kInstances = {{
    {family::sha2, 16, 63, 7, 9, 12, 14, 30},  // sha2_128s
    {family::sha2, 16, 66, 22, 3, 6, 33, 34},  // sha2_128f
    {family::sha2, 24, 63, 7, 9, 14, 17, 39},  // sha2_192s
    {family::sha2, 24, 66, 22, 3, 8, 33, 42},  // sha2_192f
    {family::sha2, 32, 64, 8, 8, 14, 22, 47},  // sha2_256s
    {family::sha2, 32, 68, 17, 4, 9, 35, 49},  // sha2_256f
    {family::shake, 16, 63, 7, 9, 12, 14, 30},  // shake_128s
    {family::shake, 16, 66, 22, 3, 6, 33, 34},  // shake_128f
    {family::shake, 24, 63, 7, 9, 14, 17, 39},  // shake_192s
    {family::shake, 24, 66, 22, 3, 8, 33, 42},  // shake_192f
    {family::shake, 32, 64, 8, 8, 14, 22, 47},  // shake_256s
    {family::shake, 32, 68, 17, 4, 9, 35, 49},  // shake_256f
}};

constexpr std::uint32_t kTypeWotsHash = 0;
constexpr std::uint32_t kTypeWotsPk = 1;
constexpr std::uint32_t kTypeTree = 2;
constexpr std::uint32_t kTypeForsTree = 3;
constexpr std::uint32_t kTypeForsRoots = 4;
constexpr std::uint32_t kTypeWotsPrf = 5;
constexpr std::uint32_t kTypeForsPrf = 6;

/// FIPS 205 Section 4.2 address: 32 bytes, big-endian fields.
struct adrs {
    std::array<std::uint8_t, 32> raw{};

    void set_layer(std::uint32_t value) noexcept { detail::store_be32(raw.data(), value); }

    void set_tree(std::uint64_t value) noexcept {
        detail::store_be32(raw.data() + 4, 0);
        detail::store_be64(raw.data() + 8, value);
    }

    void set_type(std::uint32_t value) noexcept {
        detail::store_be32(raw.data() + 16, value);
        std::fill(raw.begin() + 20, raw.end(), std::uint8_t{0});
    }

    void set_keypair(std::uint32_t value) noexcept { detail::store_be32(raw.data() + 20, value); }
    void set_chain(std::uint32_t value) noexcept { detail::store_be32(raw.data() + 24, value); }
    void set_hash(std::uint32_t value) noexcept { detail::store_be32(raw.data() + 28, value); }
    void set_tree_height(std::uint32_t value) noexcept { detail::store_be32(raw.data() + 24, value); }
    void set_tree_index(std::uint32_t value) noexcept { detail::store_be32(raw.data() + 28, value); }

    std::uint32_t get_keypair() const noexcept { return detail::load_be32(raw.data() + 20); }
    std::uint32_t get_tree_index() const noexcept { return detail::load_be32(raw.data() + 28); }

    /// FIPS 205 Section 11.2 compressed address, used by the SHA2 instantiations.
    std::array<std::uint8_t, 22> compressed() const noexcept {
        std::array<std::uint8_t, 22> out{};
        out[0] = raw[3];
        std::copy(raw.begin() + 8, raw.begin() + 16, out.begin() + 1);
        out[9] = raw[19];
        std::copy(raw.begin() + 20, raw.end(), out.begin() + 10);
        return out;
    }
};

void shake_hash(std::span<const std::uint8_t> first, std::span<const std::uint8_t> second,
                std::span<const std::uint8_t> third, std::size_t length, std::uint8_t* out) {
    shake256 xof;
    xof.update(first);
    xof.update(second);
    xof.update(third);
    xof.squeeze(std::span<std::uint8_t>(out, length));
}

template <typename Hash>
void sha2_hash(std::span<const std::uint8_t> pk_seed, const adrs& address,
               std::span<const std::uint8_t> data, std::size_t length, std::uint8_t* out) {
    constexpr std::size_t kBlock = std::is_same_v<Hash, sha256> ? 64 : 128;
    static constexpr std::array<std::uint8_t, kBlock> kZero{};
    Hash hasher;
    hasher.update(pk_seed);
    hasher.update(std::span<const std::uint8_t>(kZero.data(), kBlock - length));
    const auto compressed = address.compressed();
    hasher.update(compressed);
    hasher.update(data);
    const auto digest = hasher.finish();
    std::memcpy(out, digest.data(), length);
}

void prf(const instance& p, std::span<const std::uint8_t> pk_seed,
         std::span<const std::uint8_t> sk_seed, const adrs& address, std::uint8_t* out) {
    if (p.kind == family::shake) {
        shake_hash(pk_seed, address.raw, sk_seed, p.n, out);
    } else {
        sha2_hash<sha256>(pk_seed, address, sk_seed, p.n, out);
    }
}

void f(const instance& p, std::span<const std::uint8_t> pk_seed, const adrs& address,
       std::span<const std::uint8_t> data, std::uint8_t* out) {
    if (p.kind == family::shake) {
        shake_hash(pk_seed, address.raw, data, p.n, out);
    } else {
        sha2_hash<sha256>(pk_seed, address, data, p.n, out);
    }
}

void h(const instance& p, std::span<const std::uint8_t> pk_seed, const adrs& address,
       std::span<const std::uint8_t> data, std::uint8_t* out) {
    if (p.kind == family::shake) {
        shake_hash(pk_seed, address.raw, data, p.n, out);
    } else if (p.n == 16) {
        sha2_hash<sha256>(pk_seed, address, data, p.n, out);
    } else {
        sha2_hash<sha512>(pk_seed, address, data, p.n, out);
    }
}

template <typename Hash>
void mgf1(std::span<const std::uint8_t> first, std::span<const std::uint8_t> second,
          std::span<const std::uint8_t> third, std::uint8_t* out, std::size_t length) {
    std::array<std::uint8_t, 4> counter{};
    std::size_t done = 0;
    std::uint32_t value = 0;
    while (done < length) {
        detail::store_be32(counter.data(), value++);
        Hash hasher;
        hasher.update(first);
        hasher.update(second);
        hasher.update(third);
        hasher.update(counter);
        const auto digest = hasher.finish();
        const std::size_t take = std::min(length - done, digest.size());
        std::memcpy(out + done, digest.data(), take);
        done += take;
    }
}

void h_msg(const instance& p, std::span<const std::uint8_t> randomizer,
           std::span<const std::uint8_t> pk_seed, std::span<const std::uint8_t> pk_root,
           std::span<const std::uint8_t> message, std::uint8_t* out) {
    if (p.kind == family::shake) {
        shake256 xof;
        xof.update(randomizer);
        xof.update(pk_seed);
        xof.update(pk_root);
        xof.update(message);
        xof.squeeze(std::span<std::uint8_t>(out, p.m));
        return;
    }
    if (p.n == 16) {
        sha256 inner;
        inner.update(randomizer);
        inner.update(pk_seed);
        inner.update(pk_root);
        inner.update(message);
        const auto digest = inner.finish();
        mgf1<sha256>(randomizer, pk_seed, digest, out, p.m);
    } else {
        sha512 inner;
        inner.update(randomizer);
        inner.update(pk_seed);
        inner.update(pk_root);
        inner.update(message);
        const auto digest = inner.finish();
        mgf1<sha512>(randomizer, pk_seed, digest, out, p.m);
    }
}

void prf_msg(const instance& p, std::span<const std::uint8_t> sk_prf,
             std::span<const std::uint8_t> opt_rand, std::span<const std::uint8_t> message,
             std::uint8_t* out) {
    if (p.kind == family::shake) {
        shake256 xof;
        xof.update(sk_prf);
        xof.update(opt_rand);
        xof.update(message);
        xof.squeeze(std::span<std::uint8_t>(out, p.n));
        return;
    }
    if (p.n == 16) {
        hmac_sha256_ctx mac(sk_prf);
        mac.update(opt_rand);
        mac.update(message);
        const auto tag = mac.finish();
        std::memcpy(out, tag.data(), p.n);
    } else {
        hmac_sha512_ctx mac(sk_prf);
        mac.update(opt_rand);
        mac.update(message);
        const auto tag = mac.finish();
        std::memcpy(out, tag.data(), p.n);
    }
}

void base_2b(std::span<const std::uint8_t> input, unsigned bits, std::size_t out_len,
             std::uint32_t* out) {
    std::uint64_t total = 0;
    std::size_t consumed = 0;
    unsigned available = 0;
    const std::uint32_t mask = (std::uint32_t{1} << bits) - 1;
    for (std::size_t i = 0; i < out_len; ++i) {
        while (available < bits) {
            total = (total << 8) | input[consumed++];
            available += 8;
        }
        available -= bits;
        out[i] = static_cast<std::uint32_t>((total >> available) & mask);
    }
}

std::uint64_t to_int(std::span<const std::uint8_t> bytes) {
    std::uint64_t value = 0;
    for (const std::uint8_t byte : bytes) {
        value = (value << 8) | byte;
    }
    return value;
}

/// WOTS+ message digits: 2n base-16 message digits plus 3 checksum digits.
void wots_digits(const instance& p, std::span<const std::uint8_t> message,
                 std::uint32_t* digits) {
    const std::size_t len1 = 2 * p.n;
    base_2b(message, 4, len1, digits);
    std::uint32_t checksum = 0;
    for (std::size_t i = 0; i < len1; ++i) {
        checksum += 15 - digits[i];
    }
    checksum <<= 4;
    const std::array<std::uint8_t, 2> encoded{static_cast<std::uint8_t>(checksum >> 8),
                                              static_cast<std::uint8_t>(checksum)};
    base_2b(encoded, 4, 3, digits + len1);
}

void chain(const instance& p, std::span<const std::uint8_t> pk_seed, adrs& address,
           std::uint32_t start, std::uint32_t steps, std::uint8_t* value) {
    for (std::uint32_t j = 0; j < steps; ++j) {
        address.set_hash(start + j);
        f(p, pk_seed, address, std::span<const std::uint8_t>(value, p.n), value);
    }
}

void wots_pk_gen(const instance& p, std::span<const std::uint8_t> sk_seed,
                 std::span<const std::uint8_t> pk_seed, adrs address, std::uint8_t* out) {
    adrs sk_address = address;
    sk_address.set_type(kTypeWotsPrf);
    sk_address.set_keypair(address.get_keypair());
    std::array<std::uint8_t, kMaxLen * kMaxN> tmp{};
    for (std::size_t i = 0; i < p.len(); ++i) {
        sk_address.set_chain(static_cast<std::uint32_t>(i));
        prf(p, pk_seed, sk_seed, sk_address, tmp.data() + i * p.n);
        address.set_chain(static_cast<std::uint32_t>(i));
        chain(p, pk_seed, address, 0, 15, tmp.data() + i * p.n);
    }
    adrs pk_address = address;
    pk_address.set_type(kTypeWotsPk);
    pk_address.set_keypair(address.get_keypair());
    h(p, pk_seed, pk_address, std::span<const std::uint8_t>(tmp.data(), p.len() * p.n), out);
    detail::secure_clear(tmp.data(), tmp.size());
}

void wots_sign(const instance& p, std::span<const std::uint8_t> message,
               std::span<const std::uint8_t> sk_seed, std::span<const std::uint8_t> pk_seed,
               adrs address, std::uint8_t* out) {
    std::array<std::uint32_t, kMaxLen> digits{};
    wots_digits(p, message, digits.data());
    adrs sk_address = address;
    sk_address.set_type(kTypeWotsPrf);
    sk_address.set_keypair(address.get_keypair());
    for (std::size_t i = 0; i < p.len(); ++i) {
        sk_address.set_chain(static_cast<std::uint32_t>(i));
        std::uint8_t* element = out + i * p.n;
        prf(p, pk_seed, sk_seed, sk_address, element);
        address.set_chain(static_cast<std::uint32_t>(i));
        chain(p, pk_seed, address, 0, digits[i], element);
    }
    detail::secure_clear(digits.data(), digits.size() * sizeof(digits[0]));
}

void wots_pk_from_sig(const instance& p, std::span<const std::uint8_t> signature,
                      std::span<const std::uint8_t> message,
                      std::span<const std::uint8_t> pk_seed, adrs address, std::uint8_t* out) {
    std::array<std::uint32_t, kMaxLen> digits{};
    wots_digits(p, message, digits.data());
    std::array<std::uint8_t, kMaxLen * kMaxN> tmp{};
    for (std::size_t i = 0; i < p.len(); ++i) {
        address.set_chain(static_cast<std::uint32_t>(i));
        std::memcpy(tmp.data() + i * p.n, signature.data() + i * p.n, p.n);
        chain(p, pk_seed, address, digits[i], 15 - digits[i], tmp.data() + i * p.n);
    }
    adrs pk_address = address;
    pk_address.set_type(kTypeWotsPk);
    pk_address.set_keypair(address.get_keypair());
    h(p, pk_seed, pk_address, std::span<const std::uint8_t>(tmp.data(), p.len() * p.n), out);
    detail::secure_clear(tmp.data(), tmp.size());
    detail::secure_clear(digits.data(), digits.size() * sizeof(digits[0]));
}

void xmss_node(const instance& p, std::span<const std::uint8_t> sk_seed,
               std::span<const std::uint8_t> pk_seed, std::uint32_t index, std::uint32_t height,
               adrs address, std::uint8_t* out) {
    if (height == 0) {
        address.set_type(kTypeWotsHash);
        address.set_keypair(index);
        wots_pk_gen(p, sk_seed, pk_seed, address, out);
        return;
    }
    std::array<std::uint8_t, kMaxN> left{};
    std::array<std::uint8_t, kMaxN> right{};
    xmss_node(p, sk_seed, pk_seed, 2 * index, height - 1, address, left.data());
    xmss_node(p, sk_seed, pk_seed, 2 * index + 1, height - 1, address, right.data());
    address.set_type(kTypeTree);
    address.set_tree_height(height);
    address.set_tree_index(index);
    std::array<std::uint8_t, 2 * kMaxN> pair{};
    std::memcpy(pair.data(), left.data(), p.n);
    std::memcpy(pair.data() + p.n, right.data(), p.n);
    h(p, pk_seed, address, std::span<const std::uint8_t>(pair.data(), 2 * p.n), out);
}

void xmss_sign(const instance& p, std::span<const std::uint8_t> message,
               std::span<const std::uint8_t> sk_seed, std::span<const std::uint8_t> pk_seed,
               std::uint32_t index, adrs address, std::uint8_t* out) {
    std::array<std::array<std::uint8_t, kMaxN>, kMaxHp> auth{};
    for (std::size_t j = 0; j < p.hp; ++j) {
        const std::uint32_t sibling = (index >> j) ^ 1U;
        xmss_node(p, sk_seed, pk_seed, sibling, static_cast<std::uint32_t>(j), address,
                  auth[j].data());
    }
    address.set_type(kTypeWotsHash);
    address.set_keypair(index);
    wots_sign(p, message, sk_seed, pk_seed, address, out);
    for (std::size_t j = 0; j < p.hp; ++j) {
        std::memcpy(out + (p.len() + j) * p.n, auth[j].data(), p.n);
    }
}

void xmss_pk_from_sig(const instance& p, std::uint32_t index,
                      std::span<const std::uint8_t> signature,
                      std::span<const std::uint8_t> message,
                      std::span<const std::uint8_t> pk_seed, adrs address, std::uint8_t* out) {
    address.set_type(kTypeWotsHash);
    address.set_keypair(index);
    std::array<std::uint8_t, kMaxN> node{};
    wots_pk_from_sig(p, signature.subspan(0, p.len() * p.n), message, pk_seed, address,
                     node.data());
    address.set_type(kTypeTree);
    address.set_tree_index(index);
    std::array<std::uint8_t, 2 * kMaxN> pair{};
    std::uint32_t current = index;
    for (std::size_t j = 0; j < p.hp; ++j) {
        address.set_tree_height(static_cast<std::uint32_t>(j + 1));
        address.set_tree_index(current >> 1);
        const std::uint8_t* sibling = signature.data() + (p.len() + j) * p.n;
        if ((current & 1U) == 0) {
            std::memcpy(pair.data(), node.data(), p.n);
            std::memcpy(pair.data() + p.n, sibling, p.n);
        } else {
            std::memcpy(pair.data(), sibling, p.n);
            std::memcpy(pair.data() + p.n, node.data(), p.n);
        }
        h(p, pk_seed, address, std::span<const std::uint8_t>(pair.data(), 2 * p.n), node.data());
        current >>= 1;
    }
    std::memcpy(out, node.data(), p.n);
}

void ht_sign(const instance& p, std::span<const std::uint8_t> message,
             std::span<const std::uint8_t> sk_seed, std::span<const std::uint8_t> pk_seed,
             std::uint64_t tree, std::uint32_t leaf, std::uint8_t* out) {
    const std::size_t xmss_bytes = (p.hp + p.len()) * p.n;
    adrs address;
    address.set_tree(tree);
    xmss_sign(p, message, sk_seed, pk_seed, leaf, address, out);
    std::array<std::uint8_t, kMaxN> root{};
    xmss_pk_from_sig(p, leaf, std::span<const std::uint8_t>(out, xmss_bytes), message, pk_seed,
                     address, root.data());
    for (std::size_t j = 1; j < p.d; ++j) {
        leaf = static_cast<std::uint32_t>(tree & ((std::uint64_t{1} << p.hp) - 1));
        tree >>= p.hp;
        address.set_layer(static_cast<std::uint32_t>(j));
        address.set_tree(tree);
        std::uint8_t* layer_sig = out + j * xmss_bytes;
        xmss_sign(p, root, sk_seed, pk_seed, leaf, address, layer_sig);
        if (j + 1 < p.d) {
            xmss_pk_from_sig(p, leaf, std::span<const std::uint8_t>(layer_sig, xmss_bytes), root,
                             pk_seed, address, root.data());
        }
    }
}

bool ht_verify(const instance& p, std::span<const std::uint8_t> message,
               std::span<const std::uint8_t> signature, std::span<const std::uint8_t> pk_seed,
               std::uint64_t tree, std::uint32_t leaf,
               std::span<const std::uint8_t> pk_root) {
    const std::size_t xmss_bytes = (p.hp + p.len()) * p.n;
    adrs address;
    address.set_tree(tree);
    std::array<std::uint8_t, kMaxN> node{};
    xmss_pk_from_sig(p, leaf, signature.subspan(0, xmss_bytes), message, pk_seed, address,
                     node.data());
    for (std::size_t j = 1; j < p.d; ++j) {
        leaf = static_cast<std::uint32_t>(tree & ((std::uint64_t{1} << p.hp) - 1));
        tree >>= p.hp;
        address.set_layer(static_cast<std::uint32_t>(j));
        address.set_tree(tree);
        xmss_pk_from_sig(p, leaf, signature.subspan(j * xmss_bytes, xmss_bytes), node, pk_seed,
                         address, node.data());
    }
    return std::equal(node.begin(), node.begin() + static_cast<std::ptrdiff_t>(p.n),
                      pk_root.begin());
}

void fors_sk_gen(const instance& p, std::span<const std::uint8_t> sk_seed,
                 std::span<const std::uint8_t> pk_seed, adrs address, std::uint32_t index,
                 std::uint8_t* out) {
    adrs sk_address = address;
    sk_address.set_type(kTypeForsPrf);
    sk_address.set_keypair(address.get_keypair());
    sk_address.set_tree_index(index);
    prf(p, pk_seed, sk_seed, sk_address, out);
}

void fors_node(const instance& p, std::span<const std::uint8_t> sk_seed,
               std::span<const std::uint8_t> pk_seed, std::uint32_t index, std::uint32_t height,
               adrs address, std::uint8_t* out) {
    if (height == 0) {
        std::array<std::uint8_t, kMaxN> secret{};
        fors_sk_gen(p, sk_seed, pk_seed, address, index, secret.data());
        address.set_tree_height(0);
        address.set_tree_index(index);
        f(p, pk_seed, address, std::span<const std::uint8_t>(secret.data(), p.n), out);
        detail::secure_clear(secret.data(), secret.size());
        return;
    }
    std::array<std::uint8_t, kMaxN> left{};
    std::array<std::uint8_t, kMaxN> right{};
    fors_node(p, sk_seed, pk_seed, 2 * index, height - 1, address, left.data());
    fors_node(p, sk_seed, pk_seed, 2 * index + 1, height - 1, address, right.data());
    address.set_tree_height(height);
    address.set_tree_index(index);
    std::array<std::uint8_t, 2 * kMaxN> pair{};
    std::memcpy(pair.data(), left.data(), p.n);
    std::memcpy(pair.data() + p.n, right.data(), p.n);
    h(p, pk_seed, address, std::span<const std::uint8_t>(pair.data(), 2 * p.n), out);
}

void fors_sign(const instance& p, std::span<const std::uint8_t> digest,
               std::span<const std::uint8_t> sk_seed, std::span<const std::uint8_t> pk_seed,
               adrs address, std::uint8_t* out) {
    std::array<std::uint32_t, kMaxK> indices{};
    base_2b(digest, static_cast<unsigned>(p.a), p.k, indices.data());
    const std::uint32_t tree_size = std::uint32_t{1} << p.a;
    std::size_t offset = 0;
    for (std::size_t i = 0; i < p.k; ++i) {
        const std::uint32_t leaf = static_cast<std::uint32_t>(i) * tree_size + indices[i];
        fors_sk_gen(p, sk_seed, pk_seed, address, leaf, out + offset);
        offset += p.n;
        for (std::size_t j = 0; j < p.a; ++j) {
            const std::uint32_t sibling =
                (indices[i] >> j) ^ 1U;
            const std::uint32_t node_index =
                static_cast<std::uint32_t>(i) * (std::uint32_t{1} << (p.a - j)) + sibling;
            fors_node(p, sk_seed, pk_seed, node_index, static_cast<std::uint32_t>(j), address,
                      out + offset);
            offset += p.n;
        }
    }
}

void fors_pk_from_sig(const instance& p, std::span<const std::uint8_t> signature,
                      std::span<const std::uint8_t> digest,
                      std::span<const std::uint8_t> pk_seed, adrs address, std::uint8_t* out) {
    std::array<std::uint32_t, kMaxK> indices{};
    base_2b(digest, static_cast<unsigned>(p.a), p.k, indices.data());
    std::array<std::uint8_t, kMaxK * kMaxN> roots{};
    const std::uint32_t tree_size = std::uint32_t{1} << p.a;
    for (std::size_t i = 0; i < p.k; ++i) {
        const std::uint8_t* element = signature.data() + i * (p.a + 1) * p.n;
        address.set_tree_height(0);
        address.set_tree_index(static_cast<std::uint32_t>(i) * tree_size + indices[i]);
        std::array<std::uint8_t, kMaxN> node{};
        f(p, pk_seed, address, std::span<const std::uint8_t>(element, p.n), node.data());
        std::uint32_t current = address.get_tree_index();
        for (std::size_t j = 0; j < p.a; ++j) {
            address.set_tree_height(static_cast<std::uint32_t>(j + 1));
            address.set_tree_index(current >> 1);
            const std::uint8_t* sibling = element + (1 + j) * p.n;
            std::array<std::uint8_t, 2 * kMaxN> pair{};
            if ((current & 1U) == 0) {
                std::memcpy(pair.data(), node.data(), p.n);
                std::memcpy(pair.data() + p.n, sibling, p.n);
            } else {
                std::memcpy(pair.data(), sibling, p.n);
                std::memcpy(pair.data() + p.n, node.data(), p.n);
            }
            h(p, pk_seed, address, std::span<const std::uint8_t>(pair.data(), 2 * p.n),
              node.data());
            current >>= 1;
        }
        std::memcpy(roots.data() + i * p.n, node.data(), p.n);
    }
    adrs pk_address = address;
    pk_address.set_type(kTypeForsRoots);
    pk_address.set_keypair(address.get_keypair());
    h(p, pk_seed, pk_address, std::span<const std::uint8_t>(roots.data(), p.k * p.n), out);
    detail::secure_clear(roots.data(), roots.size());
}

struct decoded_indices {
    std::span<const std::uint8_t> digest;
    std::uint64_t tree;
    std::uint32_t leaf;
};

decoded_indices decode_digest(const instance& p, std::span<const std::uint8_t> digest) {
    const std::size_t md_bytes = (p.k * p.a + 7) / 8;
    const std::size_t tree_bits = p.h - p.hp;
    const std::size_t tree_bytes = (tree_bits + 7) / 8;
    const std::size_t leaf_bytes = (p.hp + 7) / 8;
    const std::uint64_t tree_mask =
        tree_bits == 64 ? ~std::uint64_t{0} : ((std::uint64_t{1} << tree_bits) - 1);
    const std::uint64_t leaf_mask = (std::uint64_t{1} << p.hp) - 1;
    decoded_indices result{};
    result.digest = digest.subspan(0, md_bytes);
    result.tree = to_int(digest.subspan(md_bytes, tree_bytes)) & tree_mask;
    result.leaf = static_cast<std::uint32_t>(
        to_int(digest.subspan(md_bytes + tree_bytes, leaf_bytes)) & leaf_mask);
    return result;
}

void sign_internal(const instance& p, std::span<const std::uint8_t> message,
                   std::span<const std::uint8_t> sk_seed, std::span<const std::uint8_t> sk_prf,
                   std::span<const std::uint8_t> pk_seed, std::span<const std::uint8_t> pk_root,
                   std::span<const std::uint8_t> opt_rand, std::uint8_t* out) {
    adrs address;
    std::uint8_t* randomizer = out;
    prf_msg(p, sk_prf, opt_rand, message, randomizer);
    std::array<std::uint8_t, kMaxM> digest{};
    h_msg(p, std::span<const std::uint8_t>(randomizer, p.n), pk_seed, pk_root, message,
          digest.data());
    const decoded_indices decoded =
        decode_digest(p, std::span<const std::uint8_t>(digest.data(), p.m));
    address.set_tree(decoded.tree);
    address.set_type(kTypeForsTree);
    address.set_keypair(decoded.leaf);
    std::uint8_t* fors_sig = out + p.n;
    fors_sign(p, decoded.digest, sk_seed, pk_seed, address, fors_sig);
    std::array<std::uint8_t, kMaxN> fors_pk{};
    fors_pk_from_sig(p, std::span<const std::uint8_t>(fors_sig, p.fors_bytes()), decoded.digest,
                     pk_seed, address, fors_pk.data());
    ht_sign(p, fors_pk, sk_seed, pk_seed, decoded.tree, decoded.leaf, out + p.n + p.fors_bytes());
}

bool verify_internal(const instance& p, std::span<const std::uint8_t> message,
                     std::span<const std::uint8_t> pk_seed, std::span<const std::uint8_t> pk_root,
                     std::span<const std::uint8_t> signature) {
    if (signature.size() != p.sig_bytes()) {
        return false;
    }
    const auto randomizer = signature.subspan(0, p.n);
    const auto fors_sig = signature.subspan(p.n, p.fors_bytes());
    const auto ht_sig = signature.subspan(p.n + p.fors_bytes());
    std::array<std::uint8_t, kMaxM> digest{};
    h_msg(p, randomizer, pk_seed, pk_root, message, digest.data());
    const decoded_indices decoded =
        decode_digest(p, std::span<const std::uint8_t>(digest.data(), p.m));
    adrs address;
    address.set_tree(decoded.tree);
    address.set_type(kTypeForsTree);
    address.set_keypair(decoded.leaf);
    std::array<std::uint8_t, kMaxN> fors_pk{};
    fors_pk_from_sig(p, fors_sig, decoded.digest, pk_seed, address, fors_pk.data());
    return ht_verify(p, fors_pk, ht_sig, pk_seed, decoded.tree, decoded.leaf, pk_root);
}

const instance& lookup(slhdsa_parameter_set set) noexcept {
    return kInstances[static_cast<std::size_t>(set)];
}

std::vector<std::uint8_t> with_pure_prefix(std::span<const std::uint8_t> message) {
    std::vector<std::uint8_t> prefixed;
    prefixed.reserve(message.size() + 2);
    prefixed.push_back(0);  // domain separator: pure SLH-DSA
    prefixed.push_back(0);  // context length
    prefixed.insert(prefixed.end(), message.begin(), message.end());
    return prefixed;
}

}  // namespace

slhdsa_sizes slhdsa_sizes_for(slhdsa_parameter_set set) noexcept {
    const instance& p = lookup(set);
    return slhdsa_sizes{p.n, 2 * p.n, 4 * p.n, p.sig_bytes()};
}

std::vector<std::uint8_t> slhdsa_keygen(slhdsa_parameter_set set,
                                        std::span<const std::uint8_t> sk_seed,
                                        std::span<const std::uint8_t> sk_prf,
                                        std::span<const std::uint8_t> pk_seed) {
    const instance& p = lookup(set);
    if (sk_seed.size() != p.n || sk_prf.size() != p.n || pk_seed.size() != p.n) {
        throw std::invalid_argument("slhdsa_keygen: seed length must equal n");
    }
    std::vector<std::uint8_t> private_key(4 * p.n);
    std::memcpy(private_key.data(), sk_seed.data(), p.n);
    std::memcpy(private_key.data() + p.n, sk_prf.data(), p.n);
    std::memcpy(private_key.data() + 2 * p.n, pk_seed.data(), p.n);
    adrs address;
    address.set_layer(static_cast<std::uint32_t>(p.d - 1));
    xmss_node(p, sk_seed, pk_seed, 0, static_cast<std::uint32_t>(p.hp), address,
              private_key.data() + 3 * p.n);
    return private_key;
}

std::vector<std::uint8_t> slhdsa_sign(slhdsa_parameter_set set,
                                      std::span<const std::uint8_t> private_key,
                                      std::span<const std::uint8_t> message,
                                      std::span<const std::uint8_t> opt_rand) {
    const instance& p = lookup(set);
    if (private_key.size() != 4 * p.n) {
        throw std::invalid_argument("slhdsa_sign: private key must be 4n bytes");
    }
    if (!opt_rand.empty() && opt_rand.size() != p.n) {
        throw std::invalid_argument("slhdsa_sign: opt_rand must be empty or n bytes");
    }
    const auto sk_seed = private_key.subspan(0, p.n);
    const auto sk_prf = private_key.subspan(p.n, p.n);
    const auto pk_seed = private_key.subspan(2 * p.n, p.n);
    const auto pk_root = private_key.subspan(3 * p.n, p.n);
    const auto randomizer = opt_rand.empty() ? pk_seed : opt_rand;
    const std::vector<std::uint8_t> prefixed = with_pure_prefix(message);
    std::vector<std::uint8_t> signature(p.sig_bytes());
    sign_internal(p, prefixed, sk_seed, sk_prf, pk_seed, pk_root, randomizer, signature.data());
    return signature;
}

bool slhdsa_verify(slhdsa_parameter_set set, std::span<const std::uint8_t> public_key,
                   std::span<const std::uint8_t> message,
                   std::span<const std::uint8_t> signature) {
    const instance& p = lookup(set);
    if (public_key.size() != 2 * p.n || signature.size() != p.sig_bytes()) {
        return false;
    }
    const auto pk_seed = public_key.subspan(0, p.n);
    const auto pk_root = public_key.subspan(p.n, p.n);
    const std::vector<std::uint8_t> prefixed = with_pure_prefix(message);
    return verify_internal(p, prefixed, pk_seed, pk_root, signature);
}

}  // namespace crypto_static_lib
