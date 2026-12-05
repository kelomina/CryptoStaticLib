# 构建指南

## 环境前提

- 操作系统：Windows 10 / 11
- 编译器：Visual Studio 2022 / 2026（MSVC）
- 构建工具：CMake 3.25+
- Shell：PowerShell

生成器与架构记录在 `CMakePresets.json`，当前为 `Visual Studio 18 2026` 与 `-A x64`。

## Debug 构建与测试

```powershell
cmake --preset windows-x64-debug
cmake --build --preset windows-x64-debug
ctest --preset windows-x64-debug --output-on-failure
```

## Release 构建与测试

```powershell
cmake --preset windows-x64-release
cmake --build --preset windows-x64-release
ctest --preset windows-x64-release --output-on-failure
```

## 安装

多配置生成器必须用 `--config` 指定配置：

```powershell
cmake --install build/windows-x64-debug --prefix build/install-debug --config Debug
cmake --install build/windows-x64-release --prefix build/install-release --config Release
```

0.7.0 安装产物（19 个公共头，`version.h.in` 不安装）：

```text
build/install-debug/
├── include/crypto_static_lib/
│   ├── crypto_static_lib.h
│   ├── error.h
│   ├── aes.h
│   ├── chacha20poly1305.h
│   ├── sha2.h
│   ├── sha3.h
│   ├── mac.h
│   ├── kdf.h
│   ├── x25519.h
│   ├── ed25519.h
│   ├── x448.h
│   ├── ed448.h
│   ├── ristretto255.h
│   ├── decaf448.h
│   ├── slhdsa.h
│   ├── hqc.h
│   ├── cmce.h
│   ├── bike.h
│   └── version.h
└── lib/
    ├── CryptoStaticLib.lib
    └── cmake/CryptoStaticLib/
        ├── CryptoStaticLibConfig.cmake
        ├── CryptoStaticLibConfigVersion.cmake
        ├── CryptoStaticLibTargets.cmake
        └── CryptoStaticLibTargets-debug.cmake
```

## 下游消费

```cmake
find_package(CryptoStaticLib 0.7.0 CONFIG REQUIRED)
target_link_libraries(your_target PRIVATE CryptoStaticLib::CryptoStaticLib)
```

```powershell
cmake -S your_project -B build/your_project -G "Visual Studio 18 2026" -A x64 `
  -DCMAKE_PREFIX_PATH=E:/Project/CryptoStaticLib/build/install-debug
cmake --build build/your_project --config Debug
```

## 常见故障

- **生成器不可用**：`cmake --help` 确认生成器名称并同步 `CMakePresets.json`。
- **构建/测试/安装缺少配置**：多配置生成器需显式 `--config`。
- **安装前缀错误**：确保 `--prefix` 与下游 `CMAKE_PREFIX_PATH` 指向同一安装根。
