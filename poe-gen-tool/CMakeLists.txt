# Minimum required CMake version (3.18+ for FetchContent and modern features)
cmake_minimum_required(VERSION 3.18)

# Define project name and languages
project(poe-gen-tool LANGUAGES CXX)

# CMake 4.0 removed compatibility with cmake_minimum_required(VERSION < 3.5).
# Several fetched dependencies (yaml-cpp 0.8.0, nlohmann_json 3.11.3, libcbor
# 0.11.0) still request an older minimum, so raise the policy floor to 3.5 for
# their sub-builds. This is propagated to the FetchContent sub-projects (built
# in-process) and forwarded explicitly to the libcbor ExternalProject below.
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)

option(BUILD_TESTS "Build poe-gen-tool unit tests" ON)
option(ENABLE_COVERAGE "Instrument the build with gcov/lcov coverage" OFF)

include(ExternalProject)
include(ProcessorCount)

find_program(MAKE_EXECUTABLE NAMES make gmake REQUIRED)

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

# ── libcbor 0.11.0 ────────────────────────────────────────────────────────────
set(LIBCBOR_INSTALL_DIR "${CMAKE_BINARY_DIR}/libcbor-install")

ExternalProject_Add(libcbor_ext
    URL             "https://github.com/PJK/libcbor/archive/refs/tags/v0.11.0.tar.gz"
    URL_HASH        SHA256=89e0a83d16993ce50651a7501355453f5250e8729dfc8d4a251a78ea23bb26d7
    PREFIX          ${CMAKE_BINARY_DIR}/libcbor
    CMAKE_ARGS
        -DCMAKE_INSTALL_PREFIX=${LIBCBOR_INSTALL_DIR}
        -DCMAKE_INSTALL_LIBDIR=lib
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        -DWITH_EXAMPLES=OFF
        -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5
    BUILD_BYPRODUCTS ${LIBCBOR_INSTALL_DIR}/lib/libcbor.a
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    LOG_DOWNLOAD  TRUE
    LOG_CONFIGURE TRUE
    LOG_BUILD     TRUE
    LOG_INSTALL   TRUE
)

file(MAKE_DIRECTORY "${LIBCBOR_INSTALL_DIR}/include")
add_library(libcbor STATIC IMPORTED GLOBAL)
set_target_properties(libcbor PROPERTIES
    IMPORTED_LOCATION             "${LIBCBOR_INSTALL_DIR}/lib/libcbor.a"
    INTERFACE_INCLUDE_DIRECTORIES "${LIBCBOR_INSTALL_DIR}/include"
)
add_dependencies(libcbor libcbor_ext)

find_package(Threads REQUIRED)

# Set C++ standard to C++20 (required for modern features)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)  # Disable compiler-specific extensions

# Define common compiler flags for all build types
set(COMMON_FLAGS
    -ffunction-sections
    -fdata-sections
    -fPIE
    -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type
    -Waddress -Wsequence-point -Wformat -Wformat-security -Werror=format-security
    -Wmissing-include-dirs -Wfloat-equal -Wundef -Wshadow
    -Wcast-align -Wconversion -Wredundant-decls
    -fno-delete-null-pointer-checks
    -fno-strict-overflow
)

# Enable stack protection (strong if compiler supports it)
if(CMAKE_CXX_COMPILER_VERSION VERSION_LESS "4.9")
    list(APPEND COMMON_FLAGS -fstack-protector)
else()
    list(APPEND COMMON_FLAGS -fstack-protector-strong)
endif()

# Enable Control-flow Enforcement Technology (CET) for GCC >= 8
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL "8")
    list(APPEND COMMON_FLAGS -fcf-protection)
endif()

# Set _FORTIFY_SOURCE level (default to 2 if not specified)
if(NOT DEFINED FORTIFY_SOURCE_VAL)
    set(FORTIFY_SOURCE_VAL 2)
endif()
list(APPEND COMMON_FLAGS -D_FORTIFY_SOURCE=${FORTIFY_SOURCE_VAL})

# Enable FetchContent module to manage external dependencies (CMake 3.11+)
include(FetchContent)

# Declare cxxopts as an external dependency (header-only library)
FetchContent_Declare(
    cxxopts
    GIT_REPOSITORY https://github.com/jarro2783/cxxopts.git
    # Use this commit in 'master' for latest fixes (e.g., -t=pm bug fix)
    GIT_TAG        11f26227ef8e951bdad48aeaa6537f1c5d8e9e0a
    SOURCE_DIR     ${CMAKE_BINARY_DIR}/_deps/cxxopts-src
)

# Check if cxxopts has already been downloaded and populated
FetchContent_GetProperties(cxxopts)
if(NOT cxxopts_POPULATED)
    FetchContent_Populate(cxxopts)  # Download and configure if not yet done
endif()

# Create an INTERFACE library for cxxopts (header-only, no linking needed)
add_library(cxxopts INTERFACE)
target_include_directories(cxxopts INTERFACE ${cxxopts_SOURCE_DIR}/include)

# ── yaml-cpp 0.8.0 (YAML config file support) ─────────────────────────────────
set(YAML_CPP_BUILD_TESTS   OFF CACHE BOOL "yaml-cpp: skip tests"   FORCE)
set(YAML_CPP_BUILD_TOOLS   OFF CACHE BOOL "yaml-cpp: skip tools"   FORCE)
set(YAML_CPP_BUILD_CONTRIB OFF CACHE BOOL "yaml-cpp: skip contrib" FORCE)
FetchContent_Declare(
    yaml-cpp
    GIT_REPOSITORY https://github.com/jbeder/yaml-cpp.git
    GIT_TAG        0.8.0
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(yaml-cpp)

# ── nlohmann/json 3.11.3 (header-only JSON for parsing extract output) ────────
# Chosen over RapidJSON because RapidJSON v1.1.0 (2016) has unpatched
# vulnerabilities and the upstream repo is largely unmaintained.
set(JSON_BuildTests OFF CACHE INTERNAL "nlohmann_json: skip tests")
set(JSON_Install    OFF CACHE INTERNAL "nlohmann_json: skip install rules")
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG        v3.11.3
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(nlohmann_json)

# Set compiler flags based on build type
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    list(APPEND COMMON_FLAGS -Og -ggdb -DDEBUG -UNDEBUG)
else()
    list(APPEND COMMON_FLAGS -O2 -UDEBUG -DNDEBUG)
endif()

# Define linker flags for security and optimization
set(LINK_FLAGS
    -pie
    -Wl,-z,relro,-z,now,-z,noexecstack
)

# Inject version from build system (defaults to dev build if not specified).
# Defined PUBLIC on the static lib so generate/cose_utils and tests linking
# against it all see the same kToolVersion baked in at compile time.
if(NOT DEFINED POE_VERSION)
    set(POE_VERSION "9.9.9.9-dev")
endif()

# Compile-time default config location. When empty (the default), the tool
# falls back to a portable lookup next to the executable; packaging overrides
# it with the installed conffile path.
if(NOT DEFINED POE_DEFAULT_CONFIG)
    set(POE_DEFAULT_CONFIG "")
endif()

add_library(PoeGenToolUtility STATIC
    src/utility.cpp
    src/cbor_helpers.cpp
    src/cose_utils.cpp
    src/atomic_file.cpp
    src/key_loader.cpp
    src/cert_chain.cpp
    src/commands/extract.cpp
    src/commands/generate.cpp
    src/commands/derive_tbs.cpp
    src/commands/cat_sig.cpp
    src/commands/sign.cpp
    src/commands/genkey.cpp
    src/commands/print.cpp
    src/commands/issue.cpp
    src/commands/platform_ids.cpp
    src/commands/corim_builder.cpp
    src/config/poe_config.cpp
)

target_compile_definitions(PoeGenToolUtility PUBLIC POE_VERSION="${POE_VERSION}")
target_compile_definitions(PoeGenToolUtility PUBLIC POE_DEFAULT_CONFIG="${POE_DEFAULT_CONFIG}")

target_include_directories(PoeGenToolUtility PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/inc
    ${CMAKE_CURRENT_SOURCE_DIR}/src/commands
    ${CMAKE_CURRENT_SOURCE_DIR}/src/config
)

target_compile_options(PoeGenToolUtility PRIVATE ${COMMON_FLAGS})

target_link_libraries(PoeGenToolUtility PUBLIC
    OpenSSL::Crypto
    libcbor
    yaml-cpp
    nlohmann_json::nlohmann_json
    ${CMAKE_DL_LIBS}
    Threads::Threads
    $<$<AND:$<CXX_COMPILER_ID:GNU>,$<VERSION_LESS:$<CXX_COMPILER_VERSION>,9.0>>:stdc++fs>
)

# Guarantee the ExternalProject static libraries are fully built (and their .a
# artifacts exist on disk) before anything that links against them. The
# add_dependencies() on the IMPORTED targets above does not reliably create the
# Makefile-level build ordering through a STATIC intermediary under recursive
# "make -j", which surfaces as "No rule to make target '.../libcbor.a'" when the
# poe-gen-tool executable links. Depend on the ExternalProject targets directly.
add_dependencies(PoeGenToolUtility openssl_ext libcbor_ext)

set_target_properties(PoeGenToolUtility PROPERTIES
    CXX_STANDARD          20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS        OFF
)

# Coverage instrumentation. PUBLIC so the flags propagate to every consumer
# (the poe-gen-tool executable and the unit-test binary) for both compilation
# of this library's translation units and the final link (pulls in -lgcov).
if(ENABLE_COVERAGE)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "ENABLE_COVERAGE requires GCC or Clang")
    endif()
    target_compile_options(PoeGenToolUtility PUBLIC --coverage -O0 -g)
    target_link_options(PoeGenToolUtility PUBLIC --coverage)
endif()

add_executable(${PROJECT_NAME} src/POETool.cpp)

target_compile_options(${PROJECT_NAME} PRIVATE ${COMMON_FLAGS})

target_link_options(${PROJECT_NAME} PRIVATE ${LINK_FLAGS})
target_link_libraries(${PROJECT_NAME} PRIVATE
    PoeGenToolUtility
    cxxopts
)

set_target_properties(${PROJECT_NAME} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
)

if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(test)
endif()
message(STATUS "Building ${PROJECT_NAME} v${POE_VERSION} with C++${CMAKE_CXX_STANDARD}")
message(STATUS "Compiler: ${CMAKE_CXX_COMPILER} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
