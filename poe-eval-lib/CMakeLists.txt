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
    OUTPUT_NAME intel_dcap_poe_cxx
)

# --- Install ---
include(GNUInstallDirs)

install(TARGETS PoeEvalLibrary
    LIBRARY       DESTINATION ${CMAKE_INSTALL_LIBDIR}
    PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
install(TARGETS PoeEvalLibraryStatic
    ARCHIVE       DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

if(BUILD_TESTS)
    add_subdirectory(test)
endif()
