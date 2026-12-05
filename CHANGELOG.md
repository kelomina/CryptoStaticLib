# 变更记录

本项目变更记录遵循 Keep a Changelog 风格，版本号遵循 SemVer。

## 0.7.0 - 2026-12-05

### 新增

- BIKE 后量子 KEM（BIKE v5.2，2024-10-10 官方参考实现），覆盖 BIKE-1 / BIKE-3 / BIKE-5。
- `bike_keygen` / `bike_encapsulate` / `bike_decapsulate` 与 `bike_sizes_for`；密钥生成由 64 字节 `s1 || s2` 确定性驱动，私钥为 `h0 || h1 || mu || sigma`，密文为 `c0 || c1`，共享密钥为 SHA3-384 截断 32 字节，解封装使用位翻转译码并支持隐式拒绝。
- 公共头文件扩展至 19 个，新增 `bike.h` 并纳入伞头。
- 官方 KAT 全量 `tests/data/bike-1-kat.rsp`、`bike-3-kat.rsp`、`bike-5-kat.rsp`（每参数集全部 100 个官方向量，keygen/封装/解封装逐字节比对），测试另含篡改拒绝，CTest 目标增至 21 个。
- HQC KAT 测试扩展为完整官方对齐：以 NIST AES-256 CTR DRBG 重放 48 字节种子，逐字节校验 keygen 公私钥、封装密文与共享密钥及 decaps 共享密钥（HQC-128/192/256，每参数集全部 100 个官方向量）。

### 变更

- 版本号升至 `0.7.0`。

## 0.6.0 - 2026-12-05

### 新增

- Classic McEliece 后量子 KEM（NIST 第四轮提交，2022-10-23 官方参考实现），覆盖全部 10 个参数集：`mceliece348864`、`460896`、`6688128`、`6960119`、`8192128` 及各自 `f` 快速密钥生成变体。
- `cmce_keygen` / `cmce_encapsulate` / `cmce_decapsulate` 与 `cmce_sizes_for`；密钥生成由 32 字节 `delta` 确定性驱动，密文为伴随式（96–208 字节），共享密钥为 SHAKE256 截断 32 字节，解封装支持隐式拒绝。
- 公共头文件扩展至 18 个，新增 `cmce.h` 并纳入伞头。
- 官方 KAT 子集 `tests/data/cmce-<set>-kat.rsp`（10 个参数集的 sk/ct/ss）与 `tests/data/cmce-kat-sha256.txt`（官方 pk/sk 的 SHA-256 摘要，用于逐位校验 keygen），测试另含封装往返与篡改拒绝，CTest 目标增至 20 个。

### 变更

- 版本号升至 `0.6.0`。

## 0.5.0 - 2026-12-05

### 新增

- HQC 后量子 KEM（Hamming Quasi-Cyclic，HQC v5 参考实现），覆盖 HQC-128 / HQC-192 / HQC-256。
- `hqc_keygen` / `hqc_encapsulate` / `hqc_decapsulate` 与 `hqc_sizes_for`；私钥为 32 字节主种子，密文为 `u || v || salt`，共享密钥 32 字节，支持隐式拒绝。
- 公共头文件扩展至 17 个，新增 `hqc.h` 并纳入伞头。
- 官方 KAT 子集 `tests/data/hqc-128-kat.rsp`、`hqc-192-kat.rsp`、`hqc-256-kat.rsp`（keygen 与 decaps 对齐官方向量，另含封装往返与篡改拒绝测试），CTest 目标增至 19 个。

### 变更

- 版本号升至 `0.5.0`。

## 0.4.0 - 2026-12-05

### 新增

- SLH-DSA 后量子签名（FIPS 205），覆盖 SHA2 / SHAKE 两组 128/192/256 位安全级别的 s/f 共 12 个参数集。
- `slhdsa_keygen` / `slhdsa_sign` / `slhdsa_verify` 与 `slhdsa_sizes_for`，纯 SLH-DSA（空 context），支持确定性与 hedged 变体。
- 公共头文件扩展至 16 个，新增 `slhdsa.h` 并纳入伞头。
- NIST ACVP 样例向量 `tests/data/slhdsa-kat.rsp`（keygen/siggen/sigver 含失败用例），CTest 目标增至 18 个。
- `shake256` 新增零分配 `squeeze(std::span<std::uint8_t>)` 重载。

### 变更

- 版本号升至 `0.4.0`。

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

