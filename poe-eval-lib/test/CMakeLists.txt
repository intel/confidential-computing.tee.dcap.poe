#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

include(GoogleTest)

file(GLOB POE_EVAL_LIB_UT_SOURCES
    CONFIGURE_DEPENDS
    "*_ut.cpp"
)

add_executable(PoeEvalLibraryTests ${POE_EVAL_LIB_UT_SOURCES})

target_include_directories(PoeEvalLibraryTests PRIVATE
    "${CMAKE_SOURCE_DIR}/poe-shared/test"
)

target_link_libraries(PoeEvalLibraryTests PRIVATE
    PoeEvalLibraryStatic
    GTest::gtest
    GTest::gtest_main
    OpenSSL::SSL
    OpenSSL::Crypto
)

# Register tests with CTest
gtest_discover_tests(PoeEvalLibraryTests TEST_PREFIX "PoeEvalLibrary.")
