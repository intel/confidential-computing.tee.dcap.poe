# Build Intel® Platform Ownership Endorsement Generator (Intel® POE Generator)

## Prerequisites
- CMake 3.20 or later
- C++20 compatible compiler (GCC 11+ or Clang 10+)
- A C compiler and `make` (used internally to build OpenSSL)

All other dependencies are vendored as git submodules under `external/<dep>/`
and built automatically by CMake - no system-level development packages are
required, but the submodules must be populated first: clone with
`git clone --recurse-submodules <repo-url>`, or, after a plain clone, run
`git submodule update --init --recursive` to populate the dependencies before
the CMake configure step can succeed.


| Dependency    | Version | Purpose                                     |
|:--------------|:--------|:--------------------------------------------|
| OpenSSL       | 3.5.9   | PEM parsing, randomness                     |
| cxxopts       | 3.x     | Command-line option parsing                 |
| GoogleTest    | v1.14.0 | Unit tests                                  |
| libcbor       | 0.11.0  | CBOR encoding for `generate` (poe.ctx.cbor) |
| yaml-cpp      | 0.8.0   | YAML config parsing for `generate --config` |
| nlohmann/json | v3.11.3 | JSON parsing of `platform_identifiers.json` |

Supported architectures: x86_64, aarch64.

The `script:` device-ID provider uses POSIX/Linux process and privilege
controls. The documented dropped-privilege invocation also requires
`setpriv` (util-linux) and a `nobody` account; see the
[provider instructions](README.md#script-provider-and-dropped-privileges).

## How to build this tool

Both build methods are run from the repository root (parent of
`poe-gen-tool/`) - there is no standalone build from within this
directory.

### Using make (top-level Makefile)

| Command                    | Description                      |
|:---------------------------|:---------------------------------|
| `make`                     | Release build                    |
| `make DEBUG=1`             | Debug build                      |
| `make test`                | Build + run unit tests           |
| `make deb`                 | Build Debian package             |
| `make rpm`                 | Build RPM package                |
| `make standalone_packages` | Build standalone release archive |
| `make clean`               | Clean build outputs              |
| `make distclean`           | Remove entire build directory    |

The `make` wrapper places build artifacts under the repository root's
`build/Release/` (or `build/Debug/` with `DEBUG=1`) — binaries in `bin/`,
static libraries in `lib/`.

### Using CMake directly

`poe-gen-tool/CMakeLists.txt` is not a standalone project — it depends on
targets (`PoeShared`, `OpenSSL::Crypto`, `cbor`, `yaml-cpp`, `nlohmann_json`,
`poe_compiler_settings`) that only exist once the workspace-root
`CMakeLists.txt` has run. Configure from the repository root with `-S`/`-B`,
pointing the build directory wherever you like; there is no way to `cd
poe-gen-tool && cmake -B build` on its own.

Release build:
```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --target poe-gen-tool
```

Debug build:
```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug && cmake --build build --target poe-gen-tool
```

Run these from the repository root. The compiled binary is placed in
`build/bin/poe-gen-tool`.

#### CMake options

These are set at the workspace root (`-S .`), not inside `poe-gen-tool/`:

| Option             | Required | Default       | Description                                    |
|:-------------------|:---------|:--------------|:-----------------------------------------------|
| `CMAKE_BUILD_TYPE` | Optional | `Debug`       | Build type: `Release` or `Debug`               |
| `BUILD_TESTS`      | Optional | `ON`          | Build unit tests (`build/bin/PoeGenToolTests`) |
| `POE_VERSION`      | Optional | `9.9.9.9-dev` | Version string embedded in the binary          |

Example with options:
```sh
cmake -S . -B build \
    -DCMAKE_BUILD_TYPE=Release \
    -DPOE_VERSION=1.0.0.0 \
    -DBUILD_TESTS=OFF
cmake --build build --target poe-gen-tool
```

## Running unit tests

```sh
cmake -S . -B build -DBUILD_TESTS=ON
cmake --build build --target PoeGenToolTests
ctest --test-dir build -R "^PoeGenTool\." --output-on-failure
```
