#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

project(poe-eval-tool LANGUAGES CXX)

# ----- Utility library -----
file(GLOB_RECURSE POE_EVAL_TOOL_UTILITY_SOURCES
    CONFIGURE_DEPENDS
    "src/*.cpp"
)
list(FILTER POE_EVAL_TOOL_UTILITY_SOURCES EXCLUDE REGEX "main\\.cpp$")

add_library(PoeEvalToolUtility STATIC ${POE_EVAL_TOOL_UTILITY_SOURCES})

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
)

# ----- Main executable -----
add_executable(poe-eval-tool src/main.cpp)

target_link_libraries(poe-eval-tool PRIVATE
    poe_compiler_settings
    PoeEvalToolUtility
)

# ----- Unit tests -----
if(BUILD_TESTS)
    add_subdirectory(test)
endif()
