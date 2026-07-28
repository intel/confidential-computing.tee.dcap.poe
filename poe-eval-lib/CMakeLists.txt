#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

project(poe-eval-lib LANGUAGES CXX)

include(ExternalProject)

# --- Sources ---
file(GLOB POE_EVAL_LIB_MAIN_SOURCES
    CONFIGURE_DEPENDS
    "src/*.cpp"
)
file(GLOB POE_EVAL_LIB_CBOR_SOURCES
    CONFIGURE_DEPENDS
    "src/cbor/*.cpp"
)
set(POE_EVAL_LIB_SOURCES ${POE_EVAL_LIB_MAIN_SOURCES} ${POE_EVAL_LIB_CBOR_SOURCES})

set(POE_PUBLIC_HEADERS
    src/inc/intel_dcap_poe.hpp
)

# --- Object library ---
add_library(PoeEvalLibraryObjects OBJECT ${POE_EVAL_LIB_SOURCES})
target_include_directories(PoeEvalLibraryObjects
    PUBLIC  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/inc>
            $<INSTALL_INTERFACE:include>
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${CMAKE_CURRENT_SOURCE_DIR}/src/inc
)
target_compile_definitions(PoeEvalLibraryObjects PRIVATE POE_LIBRARY_EXPORTS)
target_link_libraries(PoeEvalLibraryObjects
    PRIVATE
    poe_compiler_settings
    PoeShared
    OpenSSL::SSL
    OpenSSL::Crypto
    cbor
)

# --- Shared library ---
add_library(PoeEvalLibrary SHARED)
target_link_libraries(PoeEvalLibrary PUBLIC PoeEvalLibraryObjects)
set_target_properties(PoeEvalLibrary PROPERTIES
    OUTPUT_NAME       intel_dcap_poe_cxx
    VERSION           ${PROJECT_VERSION}
    SOVERSION         ${PROJECT_VERSION_MAJOR}
    PUBLIC_HEADER     "${POE_PUBLIC_HEADERS}"
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES
)

# --- Static library ---
add_library(PoeEvalLibraryStatic STATIC)
target_link_libraries(PoeEvalLibraryStatic PUBLIC PoeEvalLibraryObjects)
target_include_directories(PoeEvalLibraryStatic
    PUBLIC  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/inc>
)
set_target_properties(PoeEvalLibraryStatic PROPERTIES
    # OUTPUT_NAME is an internal, per-object archive name; the shippable
    # self-contained archive libintel_dcap_poe_cxx.a is produced by the bundle
    # step below (it merges this archive with PoeShared and libcbor).
    OUTPUT_NAME intel_dcap_poe_cxx_core
)

# --- Install ---
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# poe-eval-lib project() carries no VERSION; use the workspace version for the
# packaged pkg-config / CMake-config artefacts.
set(POE_PKG_VERSION ${CMAKE_PROJECT_VERSION})

# Public header ships under include/libintel-dcap-poe/ regardless of which
# library flavour is built.
install(FILES ${POE_PUBLIC_HEADERS}
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libintel-dcap-poe
)

# NOTE: the shared object is intentionally NOT installed/packaged yet.
# Per the POE Tools SAS the runtime .so is a phase-3, C-ABI-only artifact;
# the current library exposes a C++ ABI, so it is built but not shipped.

# --- Self-contained development archive: libintel_dcap_poe_cxx.a ---
# Merge PoeEvalLibraryStatic with its in-tree static dependencies (PoeShared,
# libcbor, and the vendored static OpenSSL) so external consumers only need
# -lintel_dcap_poe_cxx plus libdl/libpthread -- no system OpenSSL required.
set(POE_CXX_ARCHIVE ${CMAKE_CURRENT_BINARY_DIR}/libintel_dcap_poe_cxx.a)
set(POE_CXX_MRI     ${CMAKE_CURRENT_BINARY_DIR}/intel_dcap_poe_cxx.mri)

file(GENERATE
    OUTPUT  ${POE_CXX_MRI}
    CONTENT "create ${POE_CXX_ARCHIVE}
addlib $<TARGET_FILE:PoeEvalLibraryStatic>
addlib $<TARGET_FILE:PoeShared>
addlib $<TARGET_FILE:cbor>
addlib $<TARGET_FILE:OpenSSL::SSL>
addlib $<TARGET_FILE:OpenSSL::Crypto>
save
end
"
)

add_custom_command(
    OUTPUT  ${POE_CXX_ARCHIVE}
    COMMAND ${CMAKE_COMMAND}
            -DAR=${CMAKE_AR}
            -DMRI=${POE_CXX_MRI}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/bundle_archive.cmake
    DEPENDS PoeEvalLibraryStatic PoeShared cbor openssl_ext ${POE_CXX_MRI}
    COMMENT "Bundling self-contained libintel_dcap_poe_cxx.a"
    VERBATIM
)
add_custom_target(intel_dcap_poe_cxx ALL DEPENDS ${POE_CXX_ARCHIVE})

install(FILES ${POE_CXX_ARCHIVE}
    DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

# --- pkg-config: libintel-dcap-poe-cxx.pc ---
set(POE_PC_LIBDIR     ${CMAKE_INSTALL_FULL_LIBDIR})
set(POE_PC_INCLUDEDIR ${CMAKE_INSTALL_FULL_INCLUDEDIR})
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/libintel-dcap-poe-cxx.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/libintel-dcap-poe-cxx.pc
    @ONLY
)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/libintel-dcap-poe-cxx.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
)

# --- CMake package config: find_package(libintel-dcap-poe COMPONENTS cxx) ---
set(POE_CMAKE_CONFIG_DIR   ${CMAKE_INSTALL_LIBDIR}/cmake/libintel-dcap-poe)
set(POE_INSTALL_LIBDIR     ${CMAKE_INSTALL_LIBDIR})
set(POE_INSTALL_INCLUDEDIR ${CMAKE_INSTALL_INCLUDEDIR})
configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/libintel-dcap-poe-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/libintel-dcap-poeConfig.cmake
    INSTALL_DESTINATION ${POE_CMAKE_CONFIG_DIR}
    PATH_VARS POE_INSTALL_LIBDIR POE_INSTALL_INCLUDEDIR
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/libintel-dcap-poeConfigVersion.cmake
    VERSION ${POE_PKG_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/libintel-dcap-poeConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/libintel-dcap-poeConfigVersion.cmake
    DESTINATION ${POE_CMAKE_CONFIG_DIR}
)

if(BUILD_TESTS)
    add_subdirectory(test)
endif()
