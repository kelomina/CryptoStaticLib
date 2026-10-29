#pragma once

#include <string>
#include <stdexcept>

namespace crypto_static_lib {

/// Authentication failure or invalid padding. Never carries key or plaintext bytes.
struct crypto_error : std::runtime_error {
    using std::runtime_error::runtime_error;
};

}  // namespace crypto_static_lib


