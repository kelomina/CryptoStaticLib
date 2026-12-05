# 架构说明

## 分层

1. **公共接口层**：`include/crypto_static_lib/`，只暴露稳定声明。
2. **实现层**：`src/`，包含实现与内部头，不对外暴露。
3. **验证层**：`tests/`，单元测试、向量夹具与最小消费者。

## 模块划分

| 模块 | 源文件 | 依赖 |
| --- | --- | --- |
| 版本 | `src/version.cpp` | 无 |
| AES 分组 | `src/aes.cpp` | `aes_internal.h` |
| AES 模式 | `src/aes_modes.cpp` | `aes_internal.h`、`ct_compare.h` |
| AES AEAD | `src/aes_aead.cpp` | `aes_internal.h`、`byte_order.h`、`ct_compare.h` |
| XChaCha20-Poly1305 | `src/chacha20poly1305.cpp` | `byte_order.h`、`ct_compare.h` |
| BLAKE2b | `src/blake2b.cpp` | `byte_order.h` |
| SHA-2 | `src/sha2.cpp` | `byte_order.h` |
| SHA-3 / SHAKE | `src/sha3.cpp` | `byte_order.h` |
| HMAC | `src/mac.cpp` | `sha2.h` |
| KDF | `src/kdf.cpp` | `mac.h`、`sha2.h`、`blake2b.h` |
| Curve25519 基元 | `src/curve25519.cpp` | `curve25519_internal.h` |
| X25519 | `src/x25519.cpp` | `curve25519_internal.h` |
| Ed25519 | `src/ed25519.cpp` | `curve25519_internal.h`、`secure_clear.h` |
| Ristretto255 | `src/ristretto255.cpp` | `curve25519_internal.h` |
| Curve448 基元 | `src/curve448.cpp` | `curve448_internal.h` |
| X448 | `src/x448.cpp` | `curve448_internal.h` |
| Ed448 | `src/ed448.cpp` | `curve448_internal.h`、`secure_clear.h` |
| Decaf448 | `src/decaf448.cpp` | `curve448_internal.h` |
| SLH-DSA | `src/slhdsa.cpp` | `sha2.h`、`sha3.h`、`mac.h`、`byte_order.h`、`secure_clear.h` |
| HQC | `src/hqc.cpp` | `sha3.h`、`secure_clear.h` |
| Classic McEliece | `src/cmce.cpp` | `sha3.h` |
| BIKE | `src/bike.cpp` | `sha3.h` |

## 错误模型

- 长度/范围/参数错误 → `std::invalid_argument`
- 状态机误用 → `std::logic_error`
- 认证失败与填充错误 → `crypto_error`

## 常量时间与清零矩阵

| 敏感数据 | 清零位置 |
| --- | --- |
| AES round keys | `aes256_round_keys::~aes256_round_keys` |
| GCM H 与 GHASH 累加器 | `ghash_state` 析构 |
| XTS tweak 与 CTS 交换缓冲 | `aes_modes.cpp` 中显式 `secure_clear` |
| CCM CBC-MAC 状态 | `ccm_cbc_mac` 显式清零 |
| XChaCha 子密钥、Poly1305 r/s/acc | `poly1305_state` 析构、seal/open 清理 |
| BLAKE2b 中间态 | `blake2b_state` 析构 |
| Argon2id 工作区 | `argon2id` 结束与异常路径（`wipe`）清零 |
| HMAC ipad/opad | 各 `hmac_*_ctx` 构造与 `finish` |
| Ed25519 扩展私钥标量 | `ed25519_sign` 结束与异常路径 `secure_clear` |
| Ed448 扩展私钥标量 | `ed448_sign` 结束与异常路径 `secure_clear` |
| SLH-DSA WOTS+ / FORS 中间值 | `slhdsa.cpp` 中显式 `secure_clear` |
| HQC 私钥种子、消息与 KEM 临时值 | `hqc.cpp` 中显式 `secure_clear` |

认证标签比较统一使用 `detail::ct_equal`（逐字节 XOR 累积），填充校验逐字节累积非法标志。

## 侧信道声明

本库对认证标签与 CBC 填充做常量时间比较。AES 使用查表 S 盒而非位切片或硬件后端，Argon2id 未做内存访问混淆，因此本库不提供抗缓存时序侧信道保证。

## C++20 与 ABI

- 统一 C++20，`CXX_EXTENSIONS OFF`。
- 静态库仅在相同编译器与运行库组合内保证 ABI 兼容。

## 依赖策略

- 零第三方运行时依赖，仅用标准库。
- 不联网、不下载依赖。

## 命名空间

公共符号在 `crypto_static_lib`；内部符号在匿名命名空间或 `detail` 子命名空间。
