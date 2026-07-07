# Define project name and languages
project(poe-gen-tool LANGUAGES CXX)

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
    src/commands/prepare.cpp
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

target_link_libraries(PoeGenToolUtility PUBLIC poe_compiler_settings)

target_link_libraries(PoeGenToolUtility PUBLIC
    OpenSSL::Crypto
    cbor
    yaml-cpp
    nlohmann_json::nlohmann_json
    ${CMAKE_DL_LIBS}
    Threads::Threads
    $<$<AND:$<CXX_COMPILER_ID:GNU>,$<VERSION_LESS:$<CXX_COMPILER_VERSION>,9.0>>:stdc++fs>
)

add_executable(${PROJECT_NAME} src/POETool.cpp)

target_link_libraries(${PROJECT_NAME} PRIVATE poe_compiler_settings)

target_link_libraries(${PROJECT_NAME} PRIVATE
    PoeGenToolUtility
    cxxopts
)

set_target_properties(${PROJECT_NAME} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
)

if(BUILD_TESTS)
    add_subdirectory(test)
endif()

message(STATUS "Building ${PROJECT_NAME} v${POE_VERSION} with C++${CMAKE_CXX_STANDARD}")
message(STATUS "Compiler: ${CMAKE_CXX_COMPILER} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
