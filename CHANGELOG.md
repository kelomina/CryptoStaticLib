# 变更记录

本项目变更记录遵循 Keep a Changelog 风格，版本号遵循 SemVer。

## 0.3.0 - 2026-12-05

### 新增

- X25519 与 Ed25519（RFC 7748 / RFC 8032），含上下文签名变体与纯 API。
- X448 与 Ed448（RFC 7748 / RFC 8032）。
- Ristretto255 与 Decaf448 素阶群（RFC 9496），含 encode/decode、MAP 与非法编码拒绝。
- 公共头文件扩展至 15 个，伞头文件覆盖全部非对称 API。
- RFC 9496 附录 A/B 测试向量与交叉校验，CTest 目标增至 17 个。

### 变更

- 版本号升至 `0.3.0`。

## 0.2.0 - 2026-10-29

### 新增

- AES-256 分组加密与 ECB/CBC/CTR/OFB/CFB/XTS 模式，以及 GCM/CCM AEAD。
- XChaCha20-Poly1305 AEAD。
- SHA-256/384/512、SHA3-256/384/512、SHAKE128/256。
- HMAC-SHA256/384/512、HKDF、PBKDF2、Argon2id、`derive_key`。
- 官方与生成式交叉校验测试向量，11 个 CTest 目标。

### 变更

- 版本号升至 `0.2.0`，伞头文件扩展为完整 API。

## 0.1.0 - 2026-10-29

### 新增

- 初始化 CMake 构建、安装与包导出骨架。
- 新增公共版本查询 API `crypto_static_lib::version()`。
- 新增版本测试与最小消费者夹具。
- 新增中文文档体系与文档链接检查脚本。

