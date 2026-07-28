#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

project(poe-eval-tool LANGUAGES CXX)

# Compile-time default config location. When empty (the default), the tool
# falls back to a portable lookup next to the executable; packaging overrides
# it with the installed conffile path.
if(NOT DEFINED POE_DEFAULT_CONFIG)
    set(POE_DEFAULT_CONFIG "")
endif()

# ----- Utility library -----
file(GLOB_RECURSE POE_EVAL_TOOL_UTILITY_SOURCES
    CONFIGURE_DEPENDS
    "src/*.cpp"
)
list(FILTER POE_EVAL_TOOL_UTILITY_SOURCES EXCLUDE REGEX "main\\.cpp$")

add_library(PoeEvalToolUtility STATIC ${POE_EVAL_TOOL_UTILITY_SOURCES})

target_compile_definitions(PoeEvalToolUtility PUBLIC POE_VERSION="${POE_VERSION}")
target_compile_definitions(PoeEvalToolUtility PUBLIC POE_DEFAULT_CONFIG="${POE_DEFAULT_CONFIG}")

target_include_directories(PoeEvalToolUtility PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src/inc
)

target_link_libraries(PoeEvalToolUtility PUBLIC
    poe_compiler_settings
    PoeShared
    PoeEvalLibraryStatic
    OpenSSL::SSL
    OpenSSL::Crypto
    cbor
    cxxopts
    yaml-cpp
)

# ----- Main executable -----
add_executable(poe-eval-tool src/main.cpp)

if(STATIC_BINARY)
    target_link_options(poe-eval-tool PRIVATE -static)
endif()

target_link_libraries(poe-eval-tool PRIVATE
    poe_compiler_settings
    PoeEvalToolUtility
)

# ----- Unit tests -----
if(BUILD_TESTS)
    add_subdirectory(test)
endif()
