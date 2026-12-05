cmake_minimum_required(VERSION 3.25)

project(CryptoStaticLib VERSION 0.7.0 LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(CRYPTO_STATIC_LIB_BUILD_TESTS "Build CryptoStaticLib tests" ON)

set(CRYPTO_STATIC_LIB_SOURCES
    src/version.cpp
    src/aes.cpp
    src/aes_modes.cpp
    src/aes_aead.cpp
    src/chacha20poly1305.cpp
    src/blake2b.cpp
    src/sha2.cpp
    src/sha3.cpp
    src/mac.cpp
    src/kdf.cpp
    src/curve25519.cpp
    src/x25519.cpp
    src/ed25519.cpp
    src/curve448.cpp
    src/x448.cpp
    src/ed448.cpp
    src/ristretto255.cpp
    src/decaf448.cpp
    src/slhdsa.cpp
    src/hqc.cpp
    src/cmce.cpp
    src/bike.cpp
    # <<< append sources here
)

add_library(CryptoStaticLib STATIC ${CRYPTO_STATIC_LIB_SOURCES})
add_library(CryptoStaticLib::CryptoStaticLib ALIAS CryptoStaticLib)

target_compile_features(CryptoStaticLib PUBLIC cxx_std_20)
set_target_properties(CryptoStaticLib PROPERTIES CXX_EXTENSIONS OFF)

if(MSVC)
    target_compile_options(CryptoStaticLib PRIVATE /W4 /permissive-)
else()
    target_compile_options(CryptoStaticLib PRIVATE -Wall -Wextra -Wpedantic)
endif()

target_include_directories(CryptoStaticLib
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

configure_file(
    include/crypto_static_lib/version.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/generated/crypto_static_lib/version.h
    @ONLY
)

install(TARGETS CryptoStaticLib
    EXPORT CryptoStaticLibTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(FILES
    include/crypto_static_lib/crypto_static_lib.h
    include/crypto_static_lib/error.h
    include/crypto_static_lib/aes.h
    include/crypto_static_lib/chacha20poly1305.h
    include/crypto_static_lib/sha2.h
    include/crypto_static_lib/sha3.h
    include/crypto_static_lib/mac.h
    include/crypto_static_lib/kdf.h
    include/crypto_static_lib/x25519.h
    include/crypto_static_lib/ed25519.h
    include/crypto_static_lib/x448.h
    include/crypto_static_lib/ed448.h
    include/crypto_static_lib/ristretto255.h
    include/crypto_static_lib/decaf448.h
    include/crypto_static_lib/slhdsa.h
    include/crypto_static_lib/hqc.h
    include/crypto_static_lib/cmce.h
    include/crypto_static_lib/bike.h
    # <<< append headers here
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/crypto_static_lib
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/generated/crypto_static_lib/version.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/crypto_static_lib
)

set(CRYPTO_STATIC_LIB_CMAKE_INSTALL_DIR "${CMAKE_INSTALL_LIBDIR}/cmake/CryptoStaticLib")

configure_package_config_file(
    cmake/CryptoStaticLibConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/CryptoStaticLibConfig.cmake
    INSTALL_DESTINATION ${CRYPTO_STATIC_LIB_CMAKE_INSTALL_DIR}
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/CryptoStaticLibConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(EXPORT CryptoStaticLibTargets
    FILE CryptoStaticLibTargets.cmake
    NAMESPACE CryptoStaticLib::
    DESTINATION ${CRYPTO_STATIC_LIB_CMAKE_INSTALL_DIR}
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/CryptoStaticLibConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/CryptoStaticLibConfigVersion.cmake
    DESTINATION ${CRYPTO_STATIC_LIB_CMAKE_INSTALL_DIR}
)

if(CRYPTO_STATIC_LIB_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()














