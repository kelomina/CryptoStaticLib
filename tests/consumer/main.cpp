#include <crypto_static_lib/crypto_static_lib.h>

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
        ++failures;
    }
}

std::vector<std::uint8_t> hex(const char* text) {
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; text[i] != '\0' && text[i + 1] != '\0'; i += 2) {
        auto nibble = [](char c) -> std::uint8_t {
            return static_cast<std::uint8_t>(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
        };
        out.push_back(static_cast<std::uint8_t>((nibble(text[i]) << 4) | nibble(text[i + 1])));
    }
    return out;
}

}  // namespace

int main() {
    using namespace crypto_static_lib;

    const version_info& info = version();
    check(info.major == 0 && info.minor == 7 && info.patch == 0, "version is 0.7.0");
    check(info.text == "0.7.0", "version text is 0.7.0");

    // SHA-256("abc")
    const std::string abc = "abc";
    const sha256_digest digest = sha256::hash(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(abc.data()), abc.size()));
    const std::vector<std::uint8_t> digest_vec(digest.begin(), digest.end());
    check(digest_vec == hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
          "SHA-256(abc) matches FIPS 180-4");

    // AES-256-GCM round trip.
    aes256_key key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i);
    }
    std::array<std::uint8_t, 12> nonce{};
    nonce[11] = 7;
    const std::vector<std::uint8_t> plaintext = {1, 2, 3, 4, 5};
    const std::vector<std::uint8_t> aad = {9, 9};
    const std::vector<std::uint8_t> sealed = aes256_gcm_seal(key, nonce, plaintext, aad, 16);
    check(aes256_gcm_open(key, nonce, sealed, aad, 16) == plaintext, "AES-256-GCM round trip");

    // XChaCha20-Poly1305 round trip.
    const std::array<std::uint8_t, 32> xkey{};
    const std::array<std::uint8_t, 24> xnonce{};
    const std::vector<std::uint8_t> xplain = {10, 20, 30};
    const std::vector<std::uint8_t> xsealed = xchacha20poly1305_seal(xkey, xnonce, xplain, {});
    check(xchacha20poly1305_open(xkey, xnonce, xsealed, {}) == xplain, "XChaCha20-Poly1305 round trip");

    if (failures != 0) {
        return 1;
    }
    std::cout << "CryptoStaticLib consumer OK (" << info.text << ")\n";
    return 0;
}
