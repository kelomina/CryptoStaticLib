# CryptoStaticLib 0.7.0 后量子 KAT 全量验收报告

- 日期：2026-12-05
- 版本：`0.7.0`
- 相关提交：`731c092`（HQC KAT 官方随机流对齐）、`9cf83ae`（BIKE / HQC KAT 扩至全量）
- 结论：通过

## 1. 验收范围

本轮将 BIKE 与 HQC 的官方 KAT 从子集扩展为全量：每个参数集纳入官方响应文件的全部 100 个用例，并重新执行构建、测试、安装、消费者与文档检查。

- BIKE：BIKE-1 / BIKE-3 / BIKE-5，各 100 例。
- HQC：HQC-128 / HQC-192 / HQC-256，各 100 例。
- 其余后量子族（SLH-DSA 12 个参数集、Classic McEliece 10 个参数集）维持既有覆盖，本轮未改动实现。

## 2. 变更内容

| 文件 | 说明 | 字节数 |
| --- | --- | --- |
| `tests/data/bike-1-kat.rsp` | 官方 KAT 全量 100 例 | 1,272,398 |
| `tests/data/bike-3-kat.rsp` | 官方 KAT 全量 100 例 | 2,505,998 |
| `tests/data/bike-5-kat.rsp` | 官方 KAT 全量 100 例 | 4,137,198 |
| `tests/data/hqc-128-kat.rsp` | 官方 KAT 全量 100 例 | 1,362,301 |
| `tests/data/hqc-192-kat.rsp` | 官方 KAT 全量 100 例 | 2,725,901 |
| `tests/data/hqc-256-kat.rsp` | 官方 KAT 全量 100 例 | 4,359,101 |
| `docs/vectors.md` | BIKE / HQC 覆盖描述改为全量 | - |
| `CHANGELOG.md` | 记录全量 KAT 覆盖 | - |

测试数据合计 16,362,897 字节（约 15.6 MiB）。测试逻辑复用既有 NIST AES-256 CTR DRBG 重放：以 48 字节 KAT 种子驱动官方随机流，逐字节比对 keygen 公私钥、封装密文与共享密钥、解封装共享密钥。

## 3. 向量覆盖

| 算法族 | 参数集 | 用例数 | 校验字段 |
| --- | --- | --- | --- |
| BIKE | BIKE-1 / BIKE-3 / BIKE-5 | 3 × 100 | `seed` → DRBG → keygen `pk` / `sk`；encaps `ct` / `ss`；decaps `ss`；篡改密文隐式拒绝 |
| HQC | HQC-128 / HQC-192 / HQC-256 | 3 × 100 | `seed` → DRBG → keygen `pk` / `sk`；encaps `ct` / `ss`；decaps `ss`；篡改密文隐式拒绝 |
| SLH-DSA | SHA2 / SHAKE × 128/192/256 × s/f | 12 集 | 维持既有 ACVP 向量覆盖 |
| Classic McEliece | 10 个参数集（含 `f` 变体） | 10 集 | 维持既有 KAT 摘要与 decaps 覆盖 |

本轮新增对齐的官方向量合计 600 条（BIKE 300、HQC 300）。

## 4. 构建与测试

| 配置 | 构建 | CTest 执行方式 | 结果 | 耗时 |
| --- | --- | --- | --- | --- |
| Debug | 通过 | 20 项（排除 `crypto_bike`）+ BIKE 全量单项 | 21/21 通过 | 249s + BIKE 全量 |
| Release | 通过 | 20 项（排除 `crypto_bike`）+ BIKE 全量单项 | 21/21 通过 | 49s + BIKE 全量 |

说明：BIKE 全量含 300 次密钥生成与解封装，Debug 配置下耗时明显长于其余目标，因此单独执行；两种配置均返回 `crypto_bike: OK`。

## 5. 安装与消费者

- `cmake --install build/windows-x64-debug --prefix build/install --config Debug` 通过。
- 安装公共头 19 个，不含 `version.h.in`。
- 消费者 `find_package(CryptoStaticLib 0.7.0 CONFIG REQUIRED)` 配置、构建、运行均通过，输出 `CryptoStaticLib consumer OK (0.7.0)`。

## 6. 文档检查

- 正向：`scripts/check-docs.ps1` 通过。验收执行时为 13 个文件、23 条链接；加入本报告后复检为 14 个文件、25 条链接，均全部有效。
- 负向：`scripts/check-docs.ps1 -Root tests/docs-negative` 按预期失败，报告 1 个缺失目标。

## 7. 复现命令

```powershell
cmake --preset windows-x64-debug
cmake --build --preset windows-x64-debug
ctest --preset windows-x64-debug -E crypto_bike --output-on-failure
& build/windows-x64-debug/tests/Debug/CryptoStaticLibBikeTests.exe

cmake --preset windows-x64-release
cmake --build --preset windows-x64-release
ctest --preset windows-x64-release -E crypto_bike --output-on-failure
& build/windows-x64-release/tests/Release/CryptoStaticLibBikeTests.exe

cmake --install build/windows-x64-debug --prefix build/install --config Debug
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check-docs.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check-docs.ps1 -Root tests/docs-negative
```

## 8. 结论与剩余风险

- BIKE / HQC 共 600 条官方向量全部逐字节通过，编码器与解封装路径在三个参数集上均无偏差。
- Debug / Release 全部 21 个 CTest 目标通过；安装、消费者、文档检查符合完成定义。
- 提交 `9cf83ae` 已推送至 `origin/main`，工作树干净。
- 剩余风险：Debug 下 BIKE 全量执行时间较长，适合作为独立回归任务；测试数据体积增至约 15.6 MiB，后续新增全量 KAT 时需评估仓库体积。

相关文档：[测试向量总表](../vectors.md)、[变更记录](../../CHANGELOG.md)。
