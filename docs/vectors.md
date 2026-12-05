# 测试向量总表

所有向量均在测试中逐字节比对，禁止占位或空壳。官方向量来自公开标准；生成式交叉校验由独立实现（Python `cryptography` 50.0.1、PyNaCl、或按标准逐行转写）产出并落盘到 `tests/vectors/*.inc`。

| 算法 | 来源 | 覆盖范围 |
| --- | --- | --- |
| AES-256 分组 | FIPS 197 Appendix C.3 | 单块、逆变换、回环 |
| AES-256-ECB | SP 800-38A F.1.5 | 多块、空输入 |
| AES-256-CBC | SP 800-38A F.2.5 | 多块、PKCS#7、填充失败 |
| AES-256-CFB128 | SP 800-38A F.3.17 | 多块、部分末块 |
| AES-256-CFB8 | `gen_vectors.py:aes-cfb8` | 逐字节反馈 |
| AES-256-OFB | SP 800-38A F.4.5 | 多块、部分末块 |
| AES-256-CTR | SP 800-38A F.5.5 | 计数递增、溢出、空输入 |
| AES-256-XTS | `gen_vectors.py:aes-xts` | 全块、CTS、重复密钥、短输入 |
| AES-256-GCM | SP 800-38D TC13–TC16 | 多 tag、AAD、空明文、篡改 |
| AES-256-CCM | `gen_vectors.py:aes-ccm` | 7 种 tag、AAD、空明文 |
| GCM 短 tag | `gen_vectors.py:gcm-short-tag` | 12/13/14/15 字节 tag |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha-03 §A.3 | AAD、空明文、篡改 |
| ChaCha20 | RFC 8439 §2.4.2 | 块函数、计数器 |
| Poly1305 | RFC 8439 §2.5.2 | clamp、累加 |
| BLAKE2b-512 | RFC 7693 Appendix A | `abc`、空输入、keyed |
| SHA-256 | FIPS 180-4 B.1 | 单块、多块、百万 `a` |
| SHA-384 | FIPS 180-4 B.3 | 单块、多块、增量 |
| SHA-512 | FIPS 180-4 B.2 | 单块、多块、增量 |
| SHA3-256 | FIPS 202 §A.2 | 空串、`abc`、增量 |
| SHA3-384 | FIPS 202 §A.3 | 空串、`abc`、增量 |
| SHA3-512 | FIPS 202 §A.4 | 空串、`abc`、增量 |
| SHAKE128 | FIPS 202 §A.5 | 多长度 squeeze |
| SHAKE256 | FIPS 202 §A.6 | 多长度 squeeze |
| HMAC-SHA256/384/512 | RFC 4231 §4.2–4.7 | 短/长 key、空消息 |
| HKDF-SHA256 | RFC 5869 §A.1–A.3 | 空 salt、长 info |
| HKDF-SHA384/512 | `gen_vectors.py:hkdf` | 空 salt、长度边界 |
| PBKDF2 三种 | `gen_vectors.py:pbkdf2` | 多迭代、多块 |
| Argon2id | RFC 9106 §5.3.3 + `gen_vectors.py:argon2id-alt` | 标准参数、secret、ad |
| DeriveKey | `gen_vectors.py:derivekey` | 空 context、长度边界 |
| X25519 | RFC 7748 §6.1 | 公钥派生、共享密钥、低阶拒绝 |
| Ed25519 | RFC 8032 §7.1 | seed→pub、签名、验证、篡改 |
| X448 | RFC 7748 §6.2 | 公钥派生、共享密钥、低阶拒绝 |
| Ed448 | RFC 8032 §7.4 | 空/单字节消息、上下文、篡改 |
| Ristretto255 | RFC 9496 附录 A | 生成元倍数、非法编码拒绝、`from_uniform` |
| Decaf448 | RFC 9496 附录 B | 生成元倍数、非法编码拒绝、`from_uniform` |
| SLH-DSA | NIST ACVP-Server FIPS 205 样例向量（`tests/data/slhdsa-kat.rsp`） | 12 参数集 keygen/siggen/sigver（含失败用例） |
| HQC | 官方参考实现 KAT 全量（`tests/data/hqc-128-kat.rsp`、`hqc-192-kat.rsp`、`hqc-256-kat.rsp`，每参数集 100 例） | HQC-128/192/256 的 keygen 公私钥、封装密文与共享密钥、decaps 共享密钥按 NIST DRBG 重放逐字节对齐官方向量，另测篡改拒绝 |
| Classic McEliece | 官方 KAT 子集（`tests/data/cmce-<set>-kat.rsp`）与官方 pk/sk 的 SHA-256 摘要（`tests/data/cmce-kat-sha256.txt`） | 10 个参数集的 keygen 公私钥（按官方摘要逐位校验）与 decaps 共享密钥对齐官方向量，另测封装往返与篡改拒绝 |
| BIKE | 官方 KAT 全量（`tests/data/bike-1-kat.rsp`、`bike-3-kat.rsp`、`bike-5-kat.rsp`，每参数集 100 例） | BIKE-1/3/5 的 keygen 公私钥、封装密文与共享密钥、decaps 共享密钥逐字节对齐官方向量，另测篡改拒绝 |

## 生成器 suite 清单

`python scripts/gen_vectors.py --list` 精确输出以下 9 个名称（顺序固定）：

```text
aes-cfb8
aes-xts
aes-ccm
gcm-short-tag
xchacha
hkdf
pbkdf2
derivekey
argon2id-alt
```

脚本开头断言 `cryptography.__version__ == '50.0.1'`，生成结果以 `inline constexpr` 数组写入 `tests/vectors/*.inc`，测试通过 `target_include_directories` 指向 `tests/` 后 `#include "vectors/<name>.inc"`。
