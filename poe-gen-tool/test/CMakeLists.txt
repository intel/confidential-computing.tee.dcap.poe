#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

include(GoogleTest)

# Single test binary containing all unit tests.
# POEToolUT.cpp includes POETool.cpp directly (with 'main' macro-renamed) so
# that parse_arg() and the internal types are testable without any source
# modifications.  cxxopts must be in scope for the included translation unit.
add_executable(PoeGenToolTests
    UtilityUT.cpp
    POEToolUT.cpp
    AtomicFileUT.cpp
    ExitCodesUT.cpp
    KeyLoaderUT.cpp
    CertChainUT.cpp
    CborHelpersUT.cpp
    CoseUtilsUT.cpp
    config/PoeConfigUT.cpp
    commands/ExtractUT.cpp
    commands/GenerateUT.cpp
    commands/DeriveTbsUT.cpp
    commands/CatSigUT.cpp
    commands/SignUT.cpp
    commands/GenkeyUT.cpp
    commands/PrepareUT.cpp
    commands/PrintUT.cpp
    commands/IssueUT.cpp
)

target_link_libraries(PoeGenToolTests PRIVATE
    PoeGenToolUtility
    PoeTestUtils
    cxxopts
    yaml-cpp
    GTest::gtest
    GTest::gtest_main
)

gtest_discover_tests(PoeGenToolTests TEST_PREFIX "PoeGenTool.")
