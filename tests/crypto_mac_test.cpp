#include "test_util.h"

#include <crypto_static_lib/mac.h>

#include <span>
#include <string>
#include <vector>

namespace {

using namespace crypto_static_lib;

std::vector<std::uint8_t> bytes(std::string_view hex) { return test_util::from_hex(hex); }
std::vector<std::uint8_t> text(std::string_view s) { return {s.begin(), s.end()}; }
std::vector<std::uint8_t> repeat(std::uint8_t value, std::size_t count) { return std::vector<std::uint8_t>(count, value); }

std::vector<std::uint8_t> vec(const hmac_sha256_tag& t) { return {t.begin(), t.end()}; }
std::vector<std::uint8_t> vec(const hmac_sha384_tag& t) { return {t.begin(), t.end()}; }
std::vector<std::uint8_t> vec(const hmac_sha512_tag& t) { return {t.begin(), t.end()}; }

// RFC 4231 test cases 1-7.
void test_rfc4231_sha256() {
    CHECK_BYTES(vec(hmac_sha256(repeat(0x0b, 20), text("Hi There"))),
                bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    CHECK_BYTES(vec(hmac_sha256(text("Jefe"), text("what do ya want for nothing?"))),
                bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    CHECK_BYTES(vec(hmac_sha256(repeat(0xaa, 20), repeat(0xdd, 50))),
                bytes("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"));
    CHECK_BYTES(vec(hmac_sha256(bytes("0102030405060708090a0b0c0d0e0f10111213141516171819"),
                                repeat(0xcd, 50))),
                bytes("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"));
    CHECK_BYTES(vec(hmac_sha256(repeat(0xaa, 131),
                                text("Test Using Larger Than Block-Size Key - Hash Key First"))),
                bytes("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    CHECK_BYTES(vec(hmac_sha256(repeat(0xaa, 131),
                                text("This is a test using a larger than block-size key and a larger "
                                     "than block-size data. The key needs to be hashed before being "
                                     "used by the HMAC algorithm."))),
                bytes("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"));
}

void test_rfc4231_sha384() {
    CHECK_BYTES(vec(hmac_sha384(repeat(0x0b, 20), text("Hi There"))),
                bytes("afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
                      "faea9ea9076ede7f4af152e8b2fa9cb6"));
    CHECK_BYTES(vec(hmac_sha384(text("Jefe"), text("what do ya want for nothing?"))),
                bytes("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e"
                      "8e2240ca5e69e2c78b3239ecfab21649"));
    CHECK_BYTES(vec(hmac_sha384(repeat(0xaa, 131),
                                text("Test Using Larger Than Block-Size Key - Hash Key First"))),
                bytes("4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6"
                      "0c2ef6ab4030fe8296248df163f44952"));
}

void test_rfc4231_sha512() {
    CHECK_BYTES(vec(hmac_sha512(repeat(0x0b, 20), text("Hi There"))),
                bytes("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                      "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"));
    CHECK_BYTES(vec(hmac_sha512(text("Jefe"), text("what do ya want for nothing?"))),
                bytes("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                      "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"));
    CHECK_BYTES(vec(hmac_sha512(repeat(0xaa, 131),
                                text("Test Using Larger Than Block-Size Key - Hash Key First"))),
                bytes("80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
                      "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"));
}

void test_incremental() {
    const std::vector<std::uint8_t> key = text("incremental-key");
    const std::vector<std::uint8_t> message = text("The quick brown fox jumps over the lazy dog");

    for (std::size_t chunk : {std::size_t{1}, std::size_t{5}, std::size_t{17}}) {
        hmac_sha256_ctx c256(key);
        hmac_sha384_ctx c384(key);
        hmac_sha512_ctx c512(key);
        for (std::size_t offset = 0; offset < message.size(); offset += chunk) {
            const std::size_t take = std::min<std::size_t>(chunk, message.size() - offset);
            const std::span<const std::uint8_t> slice(message.data() + offset, take);
            c256.update(slice);
            c384.update(slice);
            c512.update(slice);
        }
        CHECK_BYTES(vec(c256.finish()), vec(hmac_sha256(key, message)));
        CHECK_BYTES(vec(c384.finish()), vec(hmac_sha384(key, message)));
        CHECK_BYTES(vec(c512.finish()), vec(hmac_sha512(key, message)));
    }
}

void test_state_machine() {
    hmac_sha256_ctx c(text("k"));
    c.update(text("a"));
    (void)c.finish();
    CHECK_THROWS_AS(c.update(text("b")), std::logic_error);
    CHECK_THROWS_AS(c.finish(), std::logic_error);

    hmac_sha384_ctx c384(text("k"));
    (void)c384.finish();
    CHECK_THROWS_AS(c384.finish(), std::logic_error);

    hmac_sha512_ctx c512(text("k"));
    (void)c512.finish();
    CHECK_THROWS_AS(c512.update(text("b")), std::logic_error);
}

}  // namespace

int main() {
    test_rfc4231_sha256();
    test_rfc4231_sha384();
    test_rfc4231_sha512();
    test_incremental();
    test_state_machine();
    return test_util::finish("crypto_mac");
}

