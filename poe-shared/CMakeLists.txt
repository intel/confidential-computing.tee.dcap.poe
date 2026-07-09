#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

project(poe-shared LANGUAGES CXX)

file(GLOB_RECURSE POE_SHARED_SOURCES
    CONFIGURE_DEPENDS
    "src/*.cpp"
)

add_library(PoeShared STATIC ${POE_SHARED_SOURCES})

target_link_libraries(PoeShared PUBLIC poe_compiler_settings)

target_include_directories(PoeShared PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/inc)

target_link_libraries(PoeShared PUBLIC
    OpenSSL::Crypto
    OpenSSL::SSL
    nlohmann_json::nlohmann_json
)

if(BUILD_TESTS)
    add_subdirectory(test)
endif()
