# API 说明

CryptoStaticLib 0.2.0 提供零第三方依赖的 C++20 静态密码库，覆盖对称加密、AEAD、哈希、MAC 与 KDF。所有符号位于 `crypto_static_lib` 命名空间。

## 头文件

```cpp
#include <crypto_static_lib/crypto_static_lib.h>  // 伞头
```

伞头文件依次包含 `error.h`、`version.h`、`aes.h`、`chacha20poly1305.h`、`sha2.h`、`sha3.h`、`mac.h`、`kdf.h`。也可以单独包含某个模块头。

## 错误模型

| 类型 | 触发条件 |
| --- | --- |
| `std::invalid_argument` | 长度、范围或参数非法 |
| `std::logic_error` | 状态机误用（如 `finish()` 后再次 `update`） |
| `crypto_error` | 认证失败或填充非法 |

`crypto_error` 派生自 `std::runtime_error`，错误消息不含密钥或明文。

## 版本查询

```cpp
struct version_info { std::uint32_t major, minor, patch; std::string_view text; };
const version_info& version() noexcept;
```

宏 `CRYPTO_STATIC_LIB_VERSION_MAJOR/MINOR/PATCH/TEXT` 由 `configure_file` 从 `project(... VERSION ...)` 派生，禁止手写。

## AES-256

```cpp
using aes256_key = std::array<std::uint8_t, 32>;
aes_block aes256_encrypt_block(const aes256_key&, std::span<const std::uint8_t, 16>);
aes_block aes256_decrypt_block(const aes256_key&, std::span<const std::uint8_t, 16>);
```

模式（完整签名见 `aes.h`）：

| 模式 | 语义 |
| --- | --- |
| ECB | 单块直通，长度须为 16 的倍数，空输入返回空 |
| CBC | PKCS#7 填充，整块也追加 16 字节；解密逐字节常量时间校验填充 |
| CTR | 128 位计数器，绝不回绕，溢出抛 `invalid_argument` |
| OFB / CFB | 无填充；CFB 仅接受 `segment_bits` 为 8 或 128 |
| XTS | 双 256 位密钥 + 128 位 tweak；支持 CTS（IEEE P1619 §5.3） |
| GCM | 96 位 nonce，`tag_len ∈ [12,16]`，tag 取前 `tag_len` 字节 |
| CCM | 96 位 nonce（L=3），`tag_len ∈ {4,6,8,10,12,14,16}` |

CCM 的附加数据长度遵循 SP 800-38C A.2.2：`< 0xFF00` 使用 2 字节编码，更大长度使用 `0xFFFE` / `0xFFFF` 扩展编码（4 / 8 字节长度域）。

## XChaCha20-Poly1305

```cpp
std::vector<std::uint8_t> xchacha20poly1305_seal(const std::array<std::uint8_t,32>&,
                                                 std::span<const std::uint8_t,24>, ...);
std::vector<std::uint8_t> xchacha20poly1305_open(const std::array<std::uint8_t,32>&,
                                                 std::span<const std::uint8_t,24>, ...);
```

24 字节 nonce，`seal` 返回 `ciphertext || tag`（16 字节 tag），`open` 常量时间校验。

## 哈希

`sha256` / `sha384` / `sha512` 为增量式 class，提供 `update`、`finish` 与静态 `hash`。`finish()` 幂等；`finish()` 后 `update` 抛 `logic_error`。

`sha3_256` / `sha3_384` / `sha3_512` 语义相同。`shake128` / `shake256` 提供 `squeeze(n)`：`squeeze(0)` 不改变状态、不 finalize；首次 `squeeze(n>0)` 后不允许再 `update`，多次 `squeeze` 连续输出。

## MAC

`hmac_sha256` / `hmac_sha384` / `hmac_sha512` 一次性函数，以及对应的 `hmac_sha256_ctx` / `hmac_sha384_ctx` / `hmac_sha512_ctx` 增量上下文。密钥长度任意（超过 block size 先哈希）。上下文 `finish` 后再 `update` 或 `finish` 抛 `logic_error`。

## KDF

- `hkdf_sha256/384/512`：`length ∈ [1, 255*hashlen]`，`salt` 为空时用 `hashlen` 个 `0x00`。
- `pbkdf2_hmac_sha256/384/512`：`iterations >= 1`、`length >= 1`。
- `argon2id`：Argon2id v=0x13，单线程按 slice 顺序处理；`salt.size() >= 8`、`m_cost_kib >= 8*lanes`、`t_cost >= 1`、`lanes ∈ [1, 0xFFFFFF]`、`length >= 4`。
- `derive_key`：`context.size() <= 255`、`length ∈ [1, 8160]`，标签为 `"CryptoStaticLib/DeriveKey/v1" || 0x00 || context`，输出为 HKDF-SHA256(ikm, salt={}, info=label, length)。

## 线程安全

所有一次性函数与独立对象实例互不共享可变状态，可在不同线程并发调用。单个增量对象不是线程安全的，需由调用方串行使用。

## SemVer

兼容策略为 `SameMajorVersion`；主版本变更表示不兼容，次版本为向后兼容新增，修订为缺陷修复。
