#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

cmake_minimum_required(VERSION 3.20)

# TODO: Add this information to build info in README.md or BUILD.md.
# Raise policy floor to 3.10 for fetched dependencies (e.g. yaml-cpp 0.8.0, nlohmann_json)
set(CMAKE_POLICY_VERSION_MINIMUM 3.10)

project(PlatformOwnershipEndorsementWorkspace
    VERSION 1.0.0
    DESCRIPTION "Platform Ownership Endorsement (POE) Workspace"
    LANGUAGES CXX
)

# Policies and general setup
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Build options
option(BUILD_TESTS         "Build unit tests"                       ON)
option(ENABLE_COVERAGE     "Instrument the build with gcov/lcov"    OFF)
option(USE_STATIC_OPENSSL  "Force compiling OpenSSL from source statically (auto-enabled if system OpenSSL is not found)" OFF)

if(BUILD_TESTS)
    enable_testing()
endif()

# Default build type for single-config generators
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    message(STATUS "No build type selected; defaulting to Debug")
    set(CMAKE_BUILD_TYPE Debug CACHE STRING
        "Build type: Debug, Release, RelWithDebInfo, MinSizeRel" FORCE)
endif()

# Global output directories
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

# Global Version
if(NOT DEFINED POE_VERSION)
    set(POE_VERSION "9.9.9.9-dev" CACHE STRING "POE Tool and Library version")
endif()
message(STATUS "POE Version: ${POE_VERSION}")

# CET (-fcf-protection) is x86-only and needs GNU>=8 or Clang>=7.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|i[3-6]86" AND
   ((CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL "8") OR
    (CMAKE_CXX_COMPILER_ID STREQUAL "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL "7")))
    set(POE_ENABLE_CET TRUE)
else()
    set(POE_ENABLE_CET FALSE)
endif()

# ----- Centralized Compiler and Hardening Settings -----
add_library(poe_compiler_settings INTERFACE)
target_compile_features(poe_compiler_settings INTERFACE cxx_std_20)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(poe_compiler_settings INTERFACE
        -ffunction-sections
        -fdata-sections
        -Wall
        -Wextra
        -Wpedantic
        -Werror
        -Wconversion
        -Wshadow
        -Wnon-virtual-dtor
        -fstack-protector-strong
    )

    if(CMAKE_BUILD_TYPE STREQUAL "Debug")
        target_compile_options(poe_compiler_settings INTERFACE -Og -g -DDEBUG -UNDEBUG)
    else()
        target_compile_options(poe_compiler_settings INTERFACE -O2 -UDEBUG -DNDEBUG -D_FORTIFY_SOURCE=2)
    endif()

    if(POE_ENABLE_CET)
        target_compile_options(poe_compiler_settings INTERFACE -fcf-protection)
    endif()

    target_link_options(poe_compiler_settings INTERFACE
        -Wl,-z,relro,-z,now,-z,noexecstack
    )
endif()

if(ENABLE_COVERAGE)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "ENABLE_COVERAGE requires GCC or Clang")
    endif()
    target_compile_options(poe_compiler_settings INTERFACE --coverage -O0 -g)
    target_link_options(poe_compiler_settings INTERFACE --coverage)
endif()

# ----- Centralized Dependencies -----
include(FetchContent)
find_program(MAKE_EXECUTABLE NAMES make gmake REQUIRED)

# nlohmann_json
set(JSON_BuildTests OFF CACHE INTERNAL "nlohmann_json: skip tests")
set(JSON_Install    OFF CACHE INTERNAL "nlohmann_json: skip install rules")
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG        v3.11.3
    GIT_SHALLOW    TRUE
)

# yaml-cpp
set(YAML_CPP_BUILD_TESTS   OFF CACHE BOOL "yaml-cpp: skip tests"   FORCE)
set(YAML_CPP_BUILD_TOOLS   OFF CACHE BOOL "yaml-cpp: skip tools"   FORCE)
set(YAML_CPP_BUILD_CONTRIB OFF CACHE BOOL "yaml-cpp: skip contrib" FORCE)
FetchContent_Declare(
    yaml-cpp
    GIT_REPOSITORY https://github.com/jbeder/yaml-cpp.git
    GIT_TAG        0.8.0
    GIT_SHALLOW    TRUE
)

# cxxopts
FetchContent_Declare(
    cxxopts
    GIT_REPOSITORY https://github.com/jarro2783/cxxopts.git
    GIT_TAG        v3.3.1
    GIT_SHALLOW    TRUE
)

# libcbor
set(WITH_EXAMPLES OFF CACHE BOOL "libcbor: skip examples" FORCE)
set(WITH_TESTS    OFF CACHE BOOL "libcbor: skip tests" FORCE)
set(SANITIZE      OFF CACHE BOOL "libcbor: disable sanitize" FORCE)
FetchContent_Declare(
    cbor
    GIT_REPOSITORY https://github.com/PJK/libcbor.git
    GIT_TAG        v0.11.0
    GIT_SHALLOW    TRUE
    EXCLUDE_FROM_ALL
)

# googletest (only needed if BUILD_TESTS is ON)
if(BUILD_TESTS)
    find_package(GTest QUIET)
    if(NOT GTest_FOUND)
        FetchContent_Declare(
            googletest
            GIT_REPOSITORY https://github.com/google/googletest.git
            GIT_TAG        v1.14.0
            GIT_SHALLOW    TRUE
        )
    endif()
endif()

# Backup flags and disable warnings for external dependencies built in-tree
set(TEMP_CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
set(TEMP_CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -w")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -w")

    # Third-party static libs also need CET, or the linker's AND-merge of GNU_PROPERTY
    # notes drops it from the final binary.
    if(POE_ENABLE_CET)
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fcf-protection")
        set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fcf-protection")
    endif()
endif()

FetchContent_MakeAvailable(nlohmann_json)
FetchContent_MakeAvailable(yaml-cpp)
FetchContent_MakeAvailable(cxxopts)
FetchContent_MakeAvailable(cbor)

if(BUILD_TESTS AND NOT GTest_FOUND)
    FetchContent_MakeAvailable(googletest)
endif()

# Restore original flags
set(CMAKE_C_FLAGS "${TEMP_CMAKE_C_FLAGS}")
set(CMAKE_CXX_FLAGS "${TEMP_CMAKE_CXX_FLAGS}")

target_include_directories(cbor PUBLIC
    ${cbor_BINARY_DIR}
)

# Mark fetched third-party headers as SYSTEM so their warnings aren't attributed
# to poe_compiler_settings' -Werror in consumers.
foreach(_dep_target IN ITEMS nlohmann_json yaml-cpp cxxopts cbor)
    if(TARGET ${_dep_target})
        get_target_property(_dep_includes ${_dep_target} INTERFACE_INCLUDE_DIRECTORIES)
        if(_dep_includes)
            set_target_properties(${_dep_target} PROPERTIES INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_dep_includes}")
        endif()
    endif()
endforeach()

# OpenSSL
if(USE_STATIC_OPENSSL)
    set(NEED_STATIC_OPENSSL TRUE)
else()
    find_package(OpenSSL QUIET)
    if(OpenSSL_FOUND)
        set(NEED_STATIC_OPENSSL FALSE)
    else()
        message(WARNING "OpenSSL not found on system — falling back to static build from source (this will take several minutes)")
        set(NEED_STATIC_OPENSSL TRUE)
    endif()
endif()

if(NEED_STATIC_OPENSSL)
    include(ExternalProject)
    include(ProcessorCount)

    ProcessorCount(OPENSSL_BUILD_JOBS)
    if(NOT OPENSSL_BUILD_JOBS OR OPENSSL_BUILD_JOBS EQUAL 0)
        set(OPENSSL_BUILD_JOBS 4)
    endif()

    set(OPENSSL_VERSION     "3.5.7")
    set(OPENSSL_URL_HASH    "SHA256=a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8")
    set(OPENSSL_INSTALL_DIR "${CMAKE_BINARY_DIR}/openssl-install")

    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64")
        set(OPENSSL_PLATFORM "linux-x86_64")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
        set(OPENSSL_PLATFORM "linux-aarch64")
    else()
        set(OPENSSL_PLATFORM "linux-generic64")
    endif()

    ExternalProject_Add(openssl_ext
        URL             "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz"
        URL_HASH        ${OPENSSL_URL_HASH}
        CONFIGURE_COMMAND <SOURCE_DIR>/Configure
            ${OPENSSL_PLATFORM}
            no-shared
            no-tests
            --prefix=${OPENSSL_INSTALL_DIR}
            --libdir=lib
        BUILD_COMMAND    ${MAKE_EXECUTABLE} -j${OPENSSL_BUILD_JOBS} build_sw
        INSTALL_COMMAND  ${MAKE_EXECUTABLE} install_sw
        LOG_DOWNLOAD     TRUE
        LOG_CONFIGURE    TRUE
        LOG_BUILD        TRUE
        LOG_INSTALL      TRUE
    )

    file(MAKE_DIRECTORY "${OPENSSL_INSTALL_DIR}/include")

    add_library(OpenSSL::Crypto STATIC IMPORTED GLOBAL)
    set_target_properties(OpenSSL::Crypto PROPERTIES
        IMPORTED_LOCATION             "${OPENSSL_INSTALL_DIR}/lib/libcrypto.a"
        INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INSTALL_DIR}/include"
    )
    add_dependencies(OpenSSL::Crypto openssl_ext)

    add_library(OpenSSL::SSL STATIC IMPORTED GLOBAL)
    set_target_properties(OpenSSL::SSL PROPERTIES
        IMPORTED_LOCATION             "${OPENSSL_INSTALL_DIR}/lib/libssl.a"
        INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INSTALL_DIR}/include"
    )
    add_dependencies(OpenSSL::SSL openssl_ext)
endif()

# Threads
find_package(Threads REQUIRED)

# ----- Sub-Projects -----
add_subdirectory(poe-shared)
add_subdirectory(poe-gen-tool)
add_subdirectory(poe-eval-lib)
add_subdirectory(poe-eval-tool)
