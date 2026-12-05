# API 说明

CryptoStaticLib 0.7.0 提供零第三方依赖的 C++20 静态密码库，覆盖对称加密、AEAD、哈希、MAC、KDF、非对称（X25519 / Ed25519 / X448 / Ed448 / Ristretto255 / Decaf448）、后量子签名（SLH-DSA）与后量子 KEM（HQC、Classic McEliece、BIKE）。所有符号位于 `crypto_static_lib` 命名空间。

## 头文件

```cpp
#include <crypto_static_lib/crypto_static_lib.h>  // 伞头
```

伞头文件依次包含 `error.h`、`version.h`、`aes.h`、`chacha20poly1305.h`、`sha2.h`、`sha3.h`、`mac.h`、`kdf.h`、`x25519.h`、`ed25519.h`、`x448.h`、`ed448.h`、`ristretto255.h`、`decaf448.h`、`slhdsa.h`、`hqc.h`、`cmce.h`、`bike.h`。也可以单独包含某个模块头。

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

## ChaCha20 / ChaCha20-Poly1305

```cpp
using chacha20_key = std::array<std::uint8_t, 32>;

std::vector<std::uint8_t> chacha20_xcrypt(const chacha20_key&, std::span<const std::uint8_t, 12>,
                                          std::uint32_t counter, std::span<const std::uint8_t> input);
std::vector<std::uint8_t> chacha20poly1305_seal(const chacha20_key&, std::span<const std::uint8_t, 12>, ...);
std::vector<std::uint8_t> chacha20poly1305_open(const chacha20_key&, std::span<const std::uint8_t, 12>, ...);
```

RFC 8439。12 字节 nonce。`chacha20_xcrypt` 加解密共用同一调用，`counter` 为初始 32 位块计数器，输入所需块数越过 `2^32` 时抛 `invalid_argument`。`seal` 返回 `ciphertext || tag`（16 字节 tag），`open` 常量时间校验，失败抛 `crypto_error`。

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

`sha3_256` / `sha3_384` / `sha3_512` 语义相同。`shake128` / `shake256` 提供 `squeeze(n)`：`squeeze(0)` 不改变状态、不 finalize；首次 `squeeze(n>0)` 后不允许再 `update`，多次 `squeeze` 连续输出。`shake256` 另有零分配重载 `squeeze(std::span<std::uint8_t>)`，写入与 span 长度相同的字节。

## MAC

`hmac_sha256` / `hmac_sha384` / `hmac_sha512` 一次性函数，以及对应的 `hmac_sha256_ctx` / `hmac_sha384_ctx` / `hmac_sha512_ctx` 增量上下文。密钥长度任意（超过 block size 先哈希）。上下文 `finish` 后再 `update` 或 `finish` 抛 `logic_error`。

## KDF

- `hkdf_sha256/384/512`：`length ∈ [1, 255*hashlen]`，`salt` 为空时用 `hashlen` 个 `0x00`。
- `pbkdf2_hmac_sha256/384/512`：`iterations >= 1`、`length >= 1`。
- `argon2id`：Argon2id v=0x13，单线程按 slice 顺序处理；`salt.size() >= 8`、`m_cost_kib >= 8*lanes`、`t_cost >= 1`、`lanes ∈ [1, 0xFFFFFF]`、`length >= 4`。
- `derive_key`：`context.size() <= 255`、`length ∈ [1, 8160]`，标签为 `"CryptoStaticLib/DeriveKey/v1" || 0x00 || context`，输出为 HKDF-SHA256(ikm, salt={}, info=label, length)。

## X25519

```cpp
using x25519_key = std::array<std::uint8_t, 32>;
x25519_key x25519_public_key(const x25519_key& secret);
x25519_key x25519(const x25519_key& secret, const x25519_key& peer_public_key);
```

RFC 7748 曲线 25519 标量乘法。`x25519_public_key` 为 `X25519(secret, 9)`。共享密钥全零（低阶点）时抛 `crypto_error`。

## Ed25519

```cpp
using ed25519_seed = std::array<std::uint8_t, 32>;
using ed25519_public_key = std::array<std::uint8_t, 32>;
using ed25519_signature = std::array<std::uint8_t, 64>;
ed25519_public_key ed25519_public_key_from_seed(const ed25519_seed& seed);
ed25519_signature ed25519_sign(const ed25519_seed& seed, std::span<const std::uint8_t> message);
bool ed25519_verify(const ed25519_public_key&, std::span<const std::uint8_t> message,
                    const ed25519_signature& signature);
```

RFC 8032 PureEdDSA（无上下文）。签名确定性：`R = H(prefix || M)`，`S = r + H(R||A||M)·k mod L`。`verify` 为严格模式：拒绝非规范点编码与 `S >= L`。

## X448

```cpp
using x448_key = std::array<std::uint8_t, 56>;
x448_key x448_public_key(const x448_key& secret);
x448_key x448(const x448_key& secret, const x448_key& peer_public_key);
```

RFC 7748 曲线 448。`x448_public_key` 为 `X448(secret, 5)`。共享密钥全零时抛 `crypto_error`。

## Ed448

```cpp
using ed448_seed = std::array<std::uint8_t, 57>;
using ed448_public_key = std::array<std::uint8_t, 57>;
using ed448_signature = std::array<std::uint8_t, 114>;
ed448_public_key ed448_public_key_from_seed(const ed448_seed& seed);
ed448_signature ed448_sign(const ed448_seed& seed, std::span<const std::uint8_t> message,
                           std::span<const std::uint8_t> context = {});
bool ed448_verify(const ed448_public_key&, std::span<const std::uint8_t> message,
                  const ed448_signature& signature, std::span<const std::uint8_t> context = {});
```

RFC 8032 Ed448（SHAKE256 域分离）。支持上下文（≤255 字节），PH 前缀为 `"SigEd448"`。`verify` 严格模式拒绝非规范点与 `S >= L`。

## Ristretto255

```cpp
using ristretto255_element = std::array<std::uint8_t, 32>;
using ristretto255_scalar = std::array<std::uint8_t, 32>;
ristretto255_element ristretto255_identity();
ristretto255_element ristretto255_generator();
ristretto255_element ristretto255_decode(std::span<const std::uint8_t, 32> encoding);
ristretto255_element ristretto255_add(const ristretto255_element&, const ristretto255_element&);
ristretto255_element ristretto255_subtract(const ristretto255_element&, const ristretto255_element&);
ristretto255_element ristretto255_negate(const ristretto255_element&);
ristretto255_element ristretto255_scalar_mult(const ristretto255_scalar&, const ristretto255_element&);
ristretto255_element ristretto255_scalar_mult_base(const ristretto255_scalar&);
ristretto255_element ristretto255_from_uniform(std::span<const std::uint8_t, 64> uniform);
bool ristretto255_equal(const ristretto255_element&, const ristretto255_element&);
```

RFC 9496 素阶群（Curve25519 的 8 阶商）。`decode` 仅接受规范编码（非负、可表示），否则抛 `crypto_error`。`from_uniform` 为 64 字节均匀串的 MAP 派生。`equal` 为编码字节相等（同群元素编码唯一）。

## Decaf448

```cpp
using decaf448_element = std::array<std::uint8_t, 56>;
using decaf448_scalar = std::array<std::uint8_t, 56>;
decaf448_element decaf448_identity();
decaf448_element decaf448_generator();
decaf448_element decaf448_decode(std::span<const std::uint8_t, 56> encoding);
decaf448_element decaf448_add(const decaf448_element&, const decaf448_element&);
decaf448_element decaf448_subtract(const decaf448_element&, const decaf448_element&);
decaf448_element decaf448_negate(const decaf448_element&);
decaf448_element decaf448_scalar_mult(const decaf448_scalar&, const decaf448_element&);
decaf448_element decaf448_scalar_mult_base(const decaf448_scalar&);
decaf448_element decaf448_from_uniform(std::span<const std::uint8_t, 112> uniform);
bool decaf448_equal(const decaf448_element&, const decaf448_element&);
```

RFC 9496 素阶群（Edwards448 的 4 阶商），生成元为 `2·B`。`decode` 拒绝非规范、非负或非平方编码，抛 `crypto_error`。`from_uniform` 为 112 字节均匀串的 MAP 派生。

## SLH-DSA

```cpp
enum class slhdsa_parameter_set {
    sha2_128s, sha2_128f, sha2_192s, sha2_192f, sha2_256s, sha2_256f,
    shake_128s, shake_128f, shake_192s, shake_192f, shake_256s, shake_256f,
};
struct slhdsa_sizes {
    std::size_t seed_bytes;         // n
    std::size_t public_key_bytes;   // 2n
    std::size_t private_key_bytes;  // 4n
    std::size_t signature_bytes;
};
slhdsa_sizes slhdsa_sizes_for(slhdsa_parameter_set set) noexcept;
std::vector<std::uint8_t> slhdsa_keygen(slhdsa_parameter_set set,
                                        std::span<const std::uint8_t> sk_seed,
                                        std::span<const std::uint8_t> sk_prf,
                                        std::span<const std::uint8_t> pk_seed);
std::vector<std::uint8_t> slhdsa_sign(slhdsa_parameter_set set,
                                      std::span<const std::uint8_t> private_key,
                                      std::span<const std::uint8_t> message,
                                      std::span<const std::uint8_t> opt_rand = {});
bool slhdsa_verify(slhdsa_parameter_set set,
                   std::span<const std::uint8_t> public_key,
                   std::span<const std::uint8_t> message,
                   std::span<const std::uint8_t> signature);
```

FIPS 205 纯 SLH-DSA（空 context，域前缀 `0x00 0x00`），实现 SHA2 与 SHAKE 两组共 12 个参数集。私钥为 `4n` 字节 `SK.seed || SK.prf || PK.seed || PK.root`，公钥为 `2n` 字节 `PK.seed || PK.root`，签名长度 7856–49856 字节。`slhdsa_keygen` 的三个种子各 `n` 字节；`slhdsa_sign` 的 `opt_rand` 为空时采用确定性变体（`opt_rand = PK.seed`），否则须为 `n` 字节（hedged）。长度不合法抛 `std::invalid_argument`；`slhdsa_verify` 对长度不符或签名无效返回 `false`。

## HQC

```cpp
enum class hqc_parameter_set { hqc_128, hqc_192, hqc_256 };

struct hqc_sizes {
    std::size_t seed_bytes;           // 32
    std::size_t public_key_bytes;     // 32 + ceil(n/8)
    std::size_t secret_key_bytes;     // 32
    std::size_t ciphertext_bytes;     // ceil(n/8) + ceil(n1*n2/8) + 16
    std::size_t shared_secret_bytes;  // 32
    std::size_t message_bytes;        // k: 16 / 24 / 32
};
hqc_sizes hqc_sizes_for(hqc_parameter_set set) noexcept;

struct hqc_keypair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> secret_key;
};
struct hqc_encapsulation {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> shared_secret;
};

hqc_keypair hqc_keygen(hqc_parameter_set set, std::span<const std::uint8_t> seed);
hqc_encapsulation hqc_encapsulate(hqc_parameter_set set,
                                  std::span<const std::uint8_t> public_key,
                                  std::span<const std::uint8_t> message,
                                  std::span<const std::uint8_t> salt);
std::vector<std::uint8_t> hqc_decapsulate(hqc_parameter_set set,
                                          std::span<const std::uint8_t> secret_key,
                                          std::span<const std::uint8_t> ciphertext);
```

HQC（Hamming Quasi-Cyclic）KEM，遵循 HQC v5 官方参考实现（pqc-hqc），覆盖 HQC-128 / HQC-192 / HQC-256。密钥生成由 32 字节主种子确定；私钥即该主种子，公钥为 `32 + ceil(n/8)` 字节（`SEED_BYTES || s`），密文为 `u || v || salt`，共享密钥 32 字节。`hqc_encapsulate` 为确定性接口：`message` 须为 `k` 字节（16 / 24 / 32），`salt` 恰为 16 字节，由调用方从 CSPRNG 提供。`hqc_decapsulate` 采用隐式拒绝，密文不匹配时返回由 `J` 导出的伪随机密钥。长度不合法抛 `std::invalid_argument`。

## Classic McEliece

```cpp
enum class cmce_parameter_set {
    mceliece348864, mceliece348864f,
    mceliece460896, mceliece460896f,
    mceliece6688128, mceliece6688128f,
    mceliece6960119, mceliece6960119f,
    mceliece8192128, mceliece8192128f,
};

struct cmce_sizes {
    std::size_t public_key_bytes;     // 261120
    std::size_t secret_key_bytes;     // 6492
    std::size_t ciphertext_bytes;     // 96（伴随式）
    std::size_t shared_secret_bytes;  // 32
    std::size_t delta_bytes;          // 32（密钥生成种子）
    std::size_t coins_bytes;          // 32（封装种子）
};
cmce_sizes cmce_sizes_for(cmce_parameter_set set) noexcept;

struct cmce_keypair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> secret_key;
};
struct cmce_encapsulation {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> shared_secret;
};

cmce_keypair cmce_keygen(cmce_parameter_set set, std::span<const std::uint8_t> delta);
cmce_encapsulation cmce_encapsulate(cmce_parameter_set set,
                                    std::span<const std::uint8_t> public_key,
                                    std::span<const std::uint8_t> coins);
std::vector<std::uint8_t> cmce_decapsulate(cmce_parameter_set set,
                                           std::span<const std::uint8_t> secret_key,
                                           std::span<const std::uint8_t> ciphertext);
```

Classic McEliece KEM（NIST 第四轮提交，2022-10-23 官方参考实现），覆盖全部 10 个参数集（`mceliece348864`、`460896`、`6688128`、`6960119`、`8192128` 及各自的 `f` 快速密钥生成变体；`f` 变体在消元末段移动列并记录枢轴）。各参数集尺寸：

| 参数集 | 公钥 | 私钥 | 密文 | 共享密钥 |
| --- | --- | --- | --- | --- |
| mceliece348864 / f | 261120 | 6492 | 96 | 32 |
| mceliece460896 / f | 524160 | 13608 | 156 | 32 |
| mceliece6688128 / f | 1044992 | 13932 | 208 | 32 |
| mceliece6960119 / f | 1047319 | 13948 | 194 | 32 |
| mceliece8192128 / f | 1357824 | 14120 | 208 | 32 |

`cmce_keygen` 为确定性接口：`delta` 为参考实现内部使用的 32 字节种子，重放同一 `delta` 可逐位复现公私钥；私钥布局为 `delta || pivots || g || controlbits || s`。`cmce_encapsulate` 以 32 字节 `coins` 经 SHAKE256 扩展后驱动重量 `t` 错误向量的拒绝采样，密文为伴随式。`cmce_decapsulate` 使用 Berlekamp 译码，失败时采用隐式拒绝（以私钥末尾 `s` 顶替错误向量），共享密钥为 SHAKE256 截断 32 字节。长度不合法抛 `std::invalid_argument`。

## BIKE

```cpp
enum class bike_parameter_set { bike1, bike3, bike5 };

struct bike_sizes {
    std::size_t public_key_bytes;     // ceil(r/8)
    std::size_t secret_key_bytes;     // 2 * public_key_bytes + 64
    std::size_t ciphertext_bytes;     // public_key_bytes + 32
    std::size_t shared_secret_bytes;  // 32
    std::size_t seed_bytes;           // 64（s1 || s2）
    std::size_t coins_bytes;          // 32（封装消息种子 m）
};
bike_sizes bike_sizes_for(bike_parameter_set set) noexcept;

struct bike_keypair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> secret_key;
};
struct bike_encapsulation {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> shared_secret;
};

bike_keypair bike_keygen(bike_parameter_set set, std::span<const std::uint8_t> seeds);
bike_encapsulation bike_encapsulate(bike_parameter_set set,
                                    std::span<const std::uint8_t> public_key,
                                    std::span<const std::uint8_t> coins);
std::vector<std::uint8_t> bike_decapsulate(bike_parameter_set set,
                                           std::span<const std::uint8_t> secret_key,
                                           std::span<const std::uint8_t> ciphertext);
```

BIKE（QC-MDPC KEM，BIKE v5.2，2024-10-10 官方参考实现），覆盖 BIKE-1 / BIKE-3 / BIKE-5。私钥布局为 `h0 || h1 || mu || sigma`（`h0`、`h1` 为重量 `dv` 的稀疏多项式，`mu` 为公钥前 32 字节，`sigma` 为 32 字节拒绝密钥），公钥为 `h = h1 * h0^-1 mod (x^r + 1)`，密文为 `c0 || c1`。`bike_keygen` 为确定性接口：`seeds` 恰为 64 字节，前 32 字节 `s1` 经 SHAKE256 顺序采样 `h0`、`h1`，后 32 字节为 `sigma`。`bike_encapsulate` 以 32 字节 `coins` 作消息种子 `m`，经 SHA3-384/SHAKE256 派生错误向量，共享密钥为 SHA3-384 截断 32 字节。`bike_decapsulate` 使用位翻转（BF）译码，失败时采用隐式拒绝（`sigma` 参与派生共享密钥）。各参数集尺寸：

| 参数集 | 公钥 | 私钥 | 密文 | 共享密钥 |
| --- | --- | --- | --- | --- |
| BIKE-1 | 1541 | 3146 | 1573 | 32 |
| BIKE-3 | 3083 | 6230 | 3115 | 32 |
| BIKE-5 | 5122 | 10308 | 5154 | 32 |

长度不合法抛 `std::invalid_argument`。

## 线程安全

所有一次性函数与独立对象实例互不共享可变状态，可在不同线程并发调用。单个增量对象不是线程安全的，需由调用方串行使用。

## SemVer

兼容策略为 `SameMajorVersion`；主版本变更表示不兼容，次版本为向后兼容新增，修订为缺陷修复。
