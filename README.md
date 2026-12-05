# CryptoStaticLib

CryptoStaticLib 是一个零第三方依赖的 C++20 静态密码库，提供对称加密、AEAD、哈希、MAC、KDF、非对称（X25519/Ed25519/X448/Ed448/Ristretto255/Decaf448）、后量子签名（SLH-DSA）与后量子 KEM（HQC、Classic McEliece、BIKE）。所有实现仅使用 C++ 标准库，不联网、不引入外部运行时。

## 覆盖范围

- AES-256：ECB、CBC、CTR、OFB、CFB-8/128、XTS（CTS）、GCM、CCM
- XChaCha20-Poly1305（draft-irtf-cfrg-xchacha-03）
- SHA-256 / SHA-384 / SHA-512（FIPS 180-4）
- SHA3-256 / SHA3-384 / SHA3-512 与 SHAKE128 / SHAKE256（FIPS 202）
- HMAC-SHA256 / SHA384 / SHA512（RFC 2104 / RFC 4231）
- HKDF（RFC 5869）、PBKDF2（RFC 8018）、Argon2id（RFC 9106）、`derive_key`
- X25519 / Ed25519（RFC 7748 / RFC 8032）
- X448 / Ed448（RFC 7748 / RFC 8032）
- Ristretto255 / Decaf448（RFC 9496）
- SLH-DSA 后量子签名（FIPS 205），SHA2 / SHAKE 两组 128/192/256 位 s/f 共 12 个参数集
- HQC 后量子 KEM（HQC v5），HQC-128 / HQC-192 / HQC-256
- Classic McEliece 后量子 KEM（NIST 第四轮，2022-10-23 参考实现），mceliece348864 / 460896 / 6688128 / 6960119 / 8192128 及各自 `f` 变体共 10 个参数集
- BIKE 后量子 KEM（BIKE v5.2，2024-10-10 参考实现），BIKE-1 / BIKE-3 / BIKE-5

## 当前版本

- 版本：`0.7.0`（见 [CHANGELOG.md](CHANGELOG.md)）
- 构建系统：CMake 3.25+，Visual Studio 生成器，MSVC x64
- 测试：21 个 CTest 目标，Debug/Release 均执行全部显式检查

## 目录结构

```text
CryptoStaticLib/
├── CMakeLists.txt              # 顶层构建、安装与包导出
├── CMakePresets.json           # Debug/Release 配置、构建、测试 preset
├── cmake/                      # 包配置模板
├── include/crypto_static_lib/  # 公共头文件与 version.h 模板
├── src/                        # 实现与内部头
├── tests/                      # 单元测试、向量夹具与消费者
├── scripts/                    # 文档检查与向量生成脚本
└── docs/                       # 开发与维护文档
```

## 构建与测试

Debug：

```powershell
cmake --preset windows-x64-debug
cmake --build --preset windows-x64-debug
ctest --preset windows-x64-debug --output-on-failure
```

Release：

```powershell
cmake --preset windows-x64-release
cmake --build --preset windows-x64-release
ctest --preset windows-x64-release --output-on-failure
```

## 安装与消费

```powershell
cmake --install build/windows-x64-debug --prefix build/install-debug --config Debug
```

下游工程：

```cmake
find_package(CryptoStaticLib 0.7.0 CONFIG REQUIRED)
target_link_libraries(your_target PRIVATE CryptoStaticLib::CryptoStaticLib)
```

## 文档入口

- [文档索引](docs/README.md)
- [架构说明](docs/architecture.md)
- [构建指南](docs/building.md)
- [API 说明](docs/api.md)
- [测试策略](docs/testing.md)
- [测试向量总表](docs/vectors.md)
- [发布流程](docs/releasing.md)
- [安全策略](docs/security.md)

## 贡献与安全

- 贡献前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)
- 安全问题请按 [SECURITY.md](SECURITY.md) 私密报告

## 许可证

本项目尚未选择许可证。在许可证确定之前，不授予任何再分发或商用许可。
