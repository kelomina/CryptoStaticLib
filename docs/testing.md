# 测试策略

## 测试目标

CTest 共 21 个目标：`version`、`crypto_aes_block`、`crypto_aes_modes`、`crypto_aes_aead`、`crypto_xchacha20poly1305`、`crypto_blake2b`、`crypto_sha2`、`crypto_sha3`、`crypto_mac`、`crypto_kdf`、`crypto_argon2id`、`crypto_x25519`、`crypto_ed25519`、`crypto_x448`、`crypto_ed448`、`crypto_ristretto255`、`crypto_decaf448`、`crypto_slhdsa`、`crypto_hqc`、`crypto_cmce`、`crypto_bike`。

`tests/test_util.h` 提供 `CHECK` / `CHECK_EQ` / `CHECK_THROWS_AS` / `CHECK_BYTES`，使用全局失败计数并在 `main` 返回非零，Release 下仍执行全部检查，不使用 `assert`。

## 命令

```powershell
cmake --preset windows-x64-debug
cmake --build --preset windows-x64-debug
ctest --preset windows-x64-debug --output-on-failure

cmake --preset windows-x64-release
cmake --build --preset windows-x64-release
ctest --preset windows-x64-release --output-on-failure
```

## 向量来源

算法测试向量来源与覆盖范围见 [vectors.md](vectors.md)。

## 生成式交叉校验

无法直接取自公开标准的向量由 `scripts/gen_vectors.py` 用独立实现生成，写入 `tests/vectors/*.inc`。运行：

```powershell
python scripts/gen_vectors.py --list
python scripts/gen_vectors.py
```
