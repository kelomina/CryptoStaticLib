#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace crypto_static_lib::detail {

/// Overwrite `n` bytes at `p` with zeroes in a way the optimizer cannot elide.
inline void secure_clear(void* p, std::size_t n) noexcept {
    auto* bytes = static_cast<volatile std::uint8_t*>(p);
    for (std::size_t i = 0; i < n; ++i) {
        bytes[i] = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

}  // namespace crypto_static_lib::detail
