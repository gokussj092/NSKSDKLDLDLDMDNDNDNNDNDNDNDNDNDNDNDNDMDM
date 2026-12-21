cmake_minimum_required(VERSION 3.22.1)
project(spdecode LANGUAGES C CXX)
option(SPDECODE_OFFLINE_NATIVE "Build standalone offline native engine" OFF)
if(NOT SPDECODE_OFFLINE_NATIVE)
add_library(spdecode_result_engine SHARED result_engine.cpp result_engine_jni.cpp)
set_target_properties(spdecode_result_engine PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES)
target_compile_options(spdecode_result_engine PRIVATE -Wall -Wextra -Werror -fvisibility=hidden -fstack-protector-strong)
target_link_options(spdecode_result_engine PRIVATE -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384)
# Opaque ELF basename (libp7x2.so); profile UI input policy only; C++ does not hold Google credentials or bearer tokens.
add_library(p7x2 SHARED spdecode_profile.cpp)
set_target_properties(p7x2 PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES)
target_compile_options(p7x2 PRIVATE -Wall -Wextra -Werror -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2)
target_link_options(p7x2 PRIVATE -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,--gc-sections -Wl,--exclude-libs,ALL "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/spdecode.exports" -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384)
endif()
# Per-build string encoding is reversible obfuscation, not secret encryption.
if(NOT DEFINED SPDECODE_CLOUD_ORIGIN)
  set(SPDECODE_CLOUD_ORIGIN "")
endif()
string(RANDOM LENGTH 3 ALPHABET "123456789" SPDECODE_STRING_KEY)
function(spdecode_encode INPUT OUTPUT)
  string(HEX "${INPUT}" HEX_VALUE)
  string(LENGTH "${HEX_VALUE}" HEX_LENGTH)
  set(ENCODED "")
  if(HEX_LENGTH GREATER 0)
    math(EXPR LAST "${HEX_LENGTH} - 2")
    foreach(OFFSET RANGE 0 ${LAST} 2)
      string(SUBSTRING "${HEX_VALUE}" ${OFFSET} 2 PAIR)
      math(EXPR INDEX "${OFFSET} / 2")
      math(EXPR VALUE "0x${PAIR} ^ ((${SPDECODE_STRING_KEY} + ${INDEX} * 31) & 255)")
      string(APPEND ENCODED "${VALUE},")
    endforeach()
  endif()
  set(${OUTPUT} "${ENCODED}0" PARENT_SCOPE)
endfunction()
spdecode_encode("${SPDECODE_CLOUD_ORIGIN}" SPDECODE_ORIGIN_BYTES)
spdecode_encode("/api/v2/transport" SPDECODE_PATH_BYTES)
configure_file(cloud_origin.h.in "${CMAKE_CURRENT_BINARY_DIR}/cloud_origin.h" @ONLY)
# Commercial account/store/support routes: encoded per build, resolved in C++.
spdecode_encode("https://spdecode.xyz" C_ORIGIN)
spdecode_encode("/api/auth/native-config" C_R1)
spdecode_encode("/api/auth/sign-in/social" C_R2)
spdecode_encode("/api/account" C_R3)
spdecode_encode("/api/account/streak" C_R4)
spdecode_encode("/api/account/profile" C_R5)
spdecode_encode("/api/store/redeem" C_R6)
spdecode_encode("/api/account/password" C_R7)
spdecode_encode("/api/auth/sign-in/email" C_R8)
spdecode_encode("/api/account/notifications" C_R9)
spdecode_encode("/api/account/activity" C_R10)
spdecode_encode("/api/support" C_R11)
spdecode_encode("/api/account/device-key" C_R12)
spdecode_encode("/api/account/delete-challenge" C_R13)
spdecode_encode("/api/account/delete" C_R14)
spdecode_encode("/api/store/quote" C_R15)
spdecode_encode("/api/store/checkout" C_R16)
spdecode_encode("/api/account/api-ip" C_R17)
spdecode_encode("/api/auth/sign-out" C_R18)
spdecode_encode("/api/store/catalog" C_R19)
spdecode_encode("/api/v2/app-analysis/" C_ANALYSIS_PRE)
spdecode_encode("/download" C_ANALYSIS_SUF)
spdecode_encode("/api/" C_API_PREFIX)
spdecode_encode("Accept" C_H_ACCEPT)
spdecode_encode("Cache-Control" C_H_CACHE)
spdecode_encode("Authorization" C_H_AUTH)
spdecode_encode("Bearer " C_H_BEARER)
spdecode_encode("Origin" C_H_ORIGIN)
spdecode_encode("Content-Type" C_H_CT)
spdecode_encode("application/json" C_V_JSON)
spdecode_encode("no-store" C_V_NOSTORE)
spdecode_encode("X-SPDECODE-Support-Avatars" C_H_SUP_AV)
spdecode_encode("shared-v1" C_V_SHARED)
spdecode_encode("X-SPDECODE-Mobile-Auth" C_H_MOB_AUTH)
spdecode_encode("android-v1" C_V_ANDROID)
spdecode_encode("set-auth-token" C_H_SET_TOKEN)
configure_file(commerce_routes.h.in "${CMAKE_CURRENT_BINARY_DIR}/commerce_routes.h" @ONLY)
if(TARGET p7x2)
  target_include_directories(p7x2 PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
endif()
# Native RFC 9180 crypto from the official pinned Mbed TLS source archive.
# Compile on GitHub runner, never on the VPS. Do not use unverified HEAD.
include(FetchContent)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
# CI prefetches and verifies this exact official source once, then uses the
# same archive for debug/release and every ABI. This avoids repeated GitHub
# release CDN requests (transient 504) without weakening the pinned SHA-256.
set(SPDECODE_MBEDTLS_ARCHIVE "$ENV{SPDECODE_MBEDTLS_ARCHIVE}")
if(SPDECODE_MBEDTLS_ARCHIVE AND EXISTS "${SPDECODE_MBEDTLS_ARCHIVE}")
  set(SPDECODE_MBEDTLS_URL "file://${SPDECODE_MBEDTLS_ARCHIVE}")
else()
  set(SPDECODE_MBEDTLS_URL
      "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.7/mbedtls-3.6.7.tar.bz2")
endif()
FetchContent_Declare(spdecode_mbedtls
  URL "${SPDECODE_MBEDTLS_URL}"
  URL_HASH SHA256=a7e8bcbec0e6f761b4af24f25677626b35f762f68eef79c08677a363212d11f6
)
FetchContent_MakeAvailable(spdecode_mbedtls)
if(SPDECODE_OFFLINE_NATIVE)
  # Pinned, reproducible sources: JSON is header-only, Argon2id is the
  # reference implementation. Neither is needed by the Cloud APK.
  FetchContent_Declare(spdecode_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG 9cca280a4d0ccf0c08f47a99aa71d1b0e52f8d03)
  FetchContent_MakeAvailable(spdecode_json)
  FetchContent_Declare(spdecode_argon2
    GIT_REPOSITORY https://github.com/P-H-C/phc-winner-argon2.git
    GIT_TAG 62358ba2123abd17fccf2a108a301d4b52c01a7c)
  FetchContent_GetProperties(spdecode_argon2)
  if(NOT spdecode_argon2_POPULATED)
    FetchContent_Populate(spdecode_argon2)
  endif()
  add_library(spdecode_argon2_ref STATIC
    ${spdecode_argon2_SOURCE_DIR}/src/argon2.c
    ${spdecode_argon2_SOURCE_DIR}/src/core.c
    ${spdecode_argon2_SOURCE_DIR}/src/encoding.c
    ${spdecode_argon2_SOURCE_DIR}/src/ref.c
    ${spdecode_argon2_SOURCE_DIR}/src/blake2/blake2b.c)
  target_compile_definitions(spdecode_argon2_ref PRIVATE ARGON2_NO_THREADS)
  target_include_directories(spdecode_argon2_ref PUBLIC
    ${spdecode_argon2_SOURCE_DIR}/include PRIVATE
    ${spdecode_argon2_SOURCE_DIR}/src)
  set_target_properties(spdecode_argon2_ref PROPERTIES POSITION_INDEPENDENT_CODE ON)
  # Reconstruct only audited, source-controlled NPV constants on the host.
  # The Android APK receives raw C++ bytes, never Python, pickle or scripts.
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  set(SPDECODE_NPV_TABLES "${CMAKE_CURRENT_BINARY_DIR}/spdecode_npv_tables.h")
  execute_process(
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../scripts/build_offline_npv_tables.py"
      --output "${SPDECODE_NPV_TABLES}"
    RESULT_VARIABLE SPDECODE_NPV_TABLES_RESULT
    OUTPUT_VARIABLE SPDECODE_NPV_TABLES_LOG
    ERROR_VARIABLE SPDECODE_NPV_TABLES_ERROR)
  if(NOT SPDECODE_NPV_TABLES_RESULT EQUAL 0)
    message(FATAL_ERROR "NPV native tables validation failed: ${SPDECODE_NPV_TABLES_ERROR}")
  endif()
  message(STATUS "${SPDECODE_NPV_TABLES_LOG}")
  add_library(offdecode SHARED
    spdecode_offline_native.cpp
    spdecode_http_custom.cpp
    spdecode_http_custom_legacy.cpp
    spdecode_http_injector.cpp
    spdecode_dark_tunnel.cpp
    spdecode_hat_tunnel.cpp
    spdecode_npv_text.cpp
    spdecode_npv_whitebox.cpp
    spdecode_npv_signed.cpp
    spdecode_npv_legacy.cpp)
  target_include_directories(offdecode PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
  target_link_libraries(offdecode PRIVATE mbedcrypto spdecode_argon2_ref nlohmann_json::nlohmann_json z)
  target_compile_features(offdecode PRIVATE cxx_std_17)
  target_compile_options(offdecode PRIVATE -Wall -Wextra -Werror
      -fvisibility=hidden -fvisibility-inlines-hidden
      -fstack-protector-strong -D_FORTIFY_SOURCE=2)
  target_link_options(offdecode PRIVATE -Wl,-z,relro,-z,now
      -Wl,-z,noexecstack -Wl,-z,max-page-size=16384)
  return()
endif()
# Opaque ELF basename reduces casual metadata; not a security boundary.
add_library(v7q3 SHARED spdecode_transport.cpp spdecode_hpke.cpp spdecode_security.cpp spdecode_session.cpp
    spdecode_keystore.cpp spdecode_keystore_policy.cpp spdecode_catalog.cpp spdecode_runtime_guard.cpp
    spdecode_code_integrity.cpp)
target_compile_definitions(v7q3 PRIVATE SPDECODE_ELF_GUARD=1)
target_link_libraries(v7q3 PRIVATE mbedcrypto dl)
target_include_directories(v7q3 PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
set_target_properties(v7q3 PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES)
target_compile_options(v7q3 PRIVATE -Wall -Wextra -Werror -fvisibility=hidden
  -fvisibility-inlines-hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2
  -ffunction-sections -fdata-sections)
# Backward-compatible ARM64 branch protection; CFI requires staged JNI/ABI QA.
if(ANDROID_ABI STREQUAL "arm64-v8a")
  target_compile_options(v7q3 PRIVATE -mbranch-protection=standard)
endif()
option(SPDECODE_ENABLE_CFI "Enable Clang LTO/CFI for staged QA" OFF)
if(SPDECODE_ENABLE_CFI AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  target_compile_options(v7q3 PRIVATE -flto=thin -fsanitize=cfi)
  target_link_options(v7q3 PRIVATE -flto=thin -fsanitize=cfi)
endif()
target_link_options(v7q3 PRIVATE
  -Wl,-z,relro,-z,now
  -Wl,-z,noexecstack -Wl,--gc-sections -Wl,--exclude-libs,ALL
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/spdecode.exports"
  -Wl,-z,max-page-size=16384
  -Wl,-z,common-page-size=16384
)
