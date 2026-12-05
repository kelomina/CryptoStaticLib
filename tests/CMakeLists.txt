add_executable(CryptoStaticLibVersionTests version_test.cpp)
target_link_libraries(CryptoStaticLibVersionTests PRIVATE CryptoStaticLib::CryptoStaticLib)
add_test(NAME version COMMAND CryptoStaticLibVersionTests)

# Each crypto_* target: executable name, source file, CTest name.
function(add_crypto_test target source test_name)
    add_executable(${target} ${source})
    target_link_libraries(${target} PRIVATE CryptoStaticLib::CryptoStaticLib)
    target_include_directories(${target} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/../src
    )
    add_test(NAME ${test_name} COMMAND ${target})
endfunction()

add_crypto_test(CryptoStaticLibAesBlockTests crypto_aes_block_test.cpp crypto_aes_block)
add_crypto_test(CryptoStaticLibAesModesTests crypto_aes_modes_test.cpp crypto_aes_modes)
add_crypto_test(CryptoStaticLibAesAeadTests crypto_aes_aead_test.cpp crypto_aes_aead)
add_crypto_test(CryptoStaticLibXChaChaTests crypto_xchacha20poly1305_test.cpp crypto_xchacha20poly1305)
add_crypto_test(CryptoStaticLibBlake2bTests crypto_blake2b_test.cpp crypto_blake2b)
add_crypto_test(CryptoStaticLibSha2Tests crypto_sha2_test.cpp crypto_sha2)
add_crypto_test(CryptoStaticLibSha3Tests crypto_sha3_test.cpp crypto_sha3)
add_crypto_test(CryptoStaticLibMacTests crypto_mac_test.cpp crypto_mac)
add_crypto_test(CryptoStaticLibKdfTests crypto_kdf_test.cpp crypto_kdf)
add_crypto_test(CryptoStaticLibArgon2idTests crypto_argon2id_test.cpp crypto_argon2id)
add_crypto_test(CryptoStaticLibX25519Tests crypto_x25519_test.cpp crypto_x25519)
add_crypto_test(CryptoStaticLibEd25519Tests crypto_ed25519_test.cpp crypto_ed25519)
add_crypto_test(CryptoStaticLibX448Tests crypto_x448_test.cpp crypto_x448)
add_crypto_test(CryptoStaticLibEd448Tests crypto_ed448_test.cpp crypto_ed448)
add_crypto_test(CryptoStaticLibRistretto255Tests crypto_ristretto255_test.cpp crypto_ristretto255)
add_crypto_test(CryptoStaticLibDecaf448Tests crypto_decaf448_test.cpp crypto_decaf448)
add_crypto_test(CryptoStaticLibSlhdsaTests crypto_slhdsa_test.cpp crypto_slhdsa)
target_compile_definitions(CryptoStaticLibSlhdsaTests PRIVATE
    SLHDSA_KAT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/data/slhdsa-kat.rsp")
add_crypto_test(CryptoStaticLibHqcTests crypto_hqc_test.cpp crypto_hqc)
target_compile_definitions(CryptoStaticLibHqcTests PRIVATE
    HQC128_KAT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/data/hqc-128-kat.rsp"
    HQC192_KAT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/data/hqc-192-kat.rsp"
    HQC256_KAT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/data/hqc-256-kat.rsp")
add_crypto_test(CryptoStaticLibCmceTests crypto_cmce_test.cpp crypto_cmce)
target_compile_definitions(CryptoStaticLibCmceTests PRIVATE
    CMCE_KAT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
add_crypto_test(CryptoStaticLibBikeTests crypto_bike_test.cpp crypto_bike)
target_compile_definitions(CryptoStaticLibBikeTests PRIVATE
    BIKE_KAT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
# <<< append test targets here


















