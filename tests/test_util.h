#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace test_util {

inline int g_failures = 0;

inline void fail(std::string_view message, std::string_view file, int line) {
    ++g_failures;
    std::cerr << "FAILED " << file << ':' << line << " : " << message << '\n';
}

inline std::string to_hex(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::uint8_t value : bytes) {
        out.push_back(kHex[value >> 4]);
        out.push_back(kHex[value & 0x0Fu]);
    }
    return out;
}

inline std::vector<std::uint8_t> from_hex(std::string_view hex) {
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> std::uint8_t {
        if (c >= '0' && c <= '9') {
            return static_cast<std::uint8_t>(c - '0');
        }
        if (c >= 'a' && c <= 'f') {
            return static_cast<std::uint8_t>(c - 'a' + 10);
        }
        if (c >= 'A' && c <= 'F') {
            return static_cast<std::uint8_t>(c - 'A' + 10);
        }
        throw std::invalid_argument("invalid hex digit");
    };
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

template <typename T>
void check_equal(const T& actual, const T& expected, std::string_view expression,
                 std::string_view file, int line) {
    if (actual == expected) {
        return;
    }
    if constexpr (requires(std::ostream& os, const T& value) { os << value; }) {
        std::cerr << "  actual:   " << actual << '\n';
        std::cerr << "  expected: " << expected << '\n';
    }
    fail(expression, file, line);
}

inline void check_bytes(std::span<const std::uint8_t> actual,
                        std::span<const std::uint8_t> expected,
                        std::string_view expression, std::string_view file, int line) {
    if (actual.size() == expected.size() && std::equal(actual.begin(), actual.end(), expected.begin())) {
        return;
    }
    std::cerr << "  actual:   " << to_hex(actual) << '\n';
    std::cerr << "  expected: " << to_hex(expected) << '\n';
    fail(expression, file, line);
}

template <typename Exception, typename Callable>
void check_throws(Callable&& callable, std::string_view expression,
                  std::string_view file, int line) {
    try {
        callable();
    } catch (const Exception&) {
        return;
    } catch (const std::exception& other) {
        std::cerr << "  wrong exception type: " << other.what() << '\n';
        fail(expression, file, line);
        return;
    }
    std::cerr << "  no exception thrown\n";
    fail(expression, file, line);
}

inline int finish(std::string_view suite_name) {
    if (g_failures != 0) {
        std::cerr << suite_name << ": " << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << suite_name << ": OK\n";
    return 0;
}

}  // namespace test_util

#define CHECK(cond)                                                       \
    do {                                                                  \
        if (!(cond)) {                                                    \
            ::test_util::fail(#cond, __FILE__, __LINE__);                 \
        }                                                                 \
    } while (false)

#define CHECK_EQ(actual, expected)                                        \
    do {                                                                  \
        ::test_util::check_equal((actual), (expected), #actual " == " #expected, \
                                 __FILE__, __LINE__);                     \
    } while (false)

#define CHECK_BYTES(actual, expected)                                     \
    do {                                                                  \
        ::test_util::check_bytes(std::span<const std::uint8_t>((actual)), \
                                 std::span<const std::uint8_t>((expected)), \
                                 #actual " == " #expected, __FILE__, __LINE__); \
    } while (false)

#define CHECK_THROWS_AS(expression, exception_type)                       \
    do {                                                                  \
        ::test_util::check_throws<exception_type>([&] { (void)(expression); }, \
                                                  #expression " throws " #exception_type, \
                                                  __FILE__, __LINE__);    \
    } while (false)


