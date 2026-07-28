# Intel® Platform Ownership Endorsement Evaluator (Intel® POE Evaluator) - Library

`poe-eval-lib` is a C++ library implementing the core Platform
Ownership Endorsement (POE) verification logic. `poe-eval-tool` is a CLI
wrapper built on top of this library; applications that need to verify a
POE in-process, without shelling out to the CLI tool, can embed the
library directly.

It verifies a signed POE CoRIM against a TEE quote and extracts the
endorsed platform owner's identity, letting a relying party
cryptographically confirm who has physical possession of a Confidential
Computing platform.

See the [POE Endorsements IETF draft](https://datatracker.ietf.org/doc/draft-bzb-rats-intel-poe-endorsements/)
for the underlying CoRIM/endorsement format this library verifies.

## Public API

The library exposes a **single entry point**:

```cpp
#include <libintel-dcap-poe/intel_dcap_poe.hpp>

namespace intel::dcap::poe {

[[nodiscard]] PoeStatus IdentifyPlatformOwner(const PoeInput& input, PoeOutput& output) noexcept;

}
```

- `IdentifyPlatformOwner` never throws — all failures are reported via the
  return value. It is thread-safe provided the caller does not concurrently
  modify the memory referenced by `input`.
- On any non-`PoeStatus::OK` return, `output` must **not** be read; its
  contents are unspecified.

### Input

```cpp
struct PoeInput {
    std::span<const std::byte> signedCorim;  // signed POE CoRIM bytes
    std::span<const std::byte> quote;        // raw TEE quote bytes (SGX v3 / TDX v4 / v5)
};
```

The caller retains ownership of both buffers; they must remain valid for
the duration of the call.

### Output (populated only on `PoeStatus::OK`)

| Field | Type | Description |
|---|---|---|
| `signingCertChainPem` | `std::string` | PEM chain from the CoRIM's x5chain (leaf first, root last) |
| `platformInstanceId` | `std::string` | Cross-validated PIID, uppercase unseparated hex |
| `ownerName` | `std::string` | Endorsed platform owner |
| `signerName` | `std::string` | CoRIM signer name |
| `refreshUri` | `std::optional<std::string>` | Optional refresh URI from the protected header |
| `endorsementNotBefore` / `endorsementNotAfter` | `std::chrono::system_clock::time_point` | Validity window recorded in the CoRIM |
| `effectiveNotBefore` / `effectiveNotAfter` | `std::chrono::system_clock::time_point` | Effective validity window (intersection of CoRIM validity and signing chain validity) |

### Status codes

`PoeStatus` is zero on success and a distinct negative value per failure
category, so callers can branch on the specific failure without parsing
error text:

| Status | Meaning |
|---|---|
| `OK` | Success |
| `ERROR_INVALID_ARGUMENT` | An input argument is null or empty |
| `ERROR_CORIM_PARSE_FAILED` | Failed to parse the signed CoRIM structure |
| `ERROR_QUOTE_PARSE_FAILED` | Failed to parse the quote |
| `ERROR_UNSUPPORTED_QUOTE_VERSION` | Quote version is not supported (expected SGX v3, TDX v4/v5) |
| `ERROR_UNSUPPORTED_PLATFORM` | Recognized quote version whose platform is out of scope |
| `ERROR_SIGNATURE_INVALID` | POE signature verification failed |
| `ERROR_CERT_CHAIN_INVALID` | x5chain in the CoRIM is malformed or inconsistent |
| `ERROR_PIID_MISMATCH` | PIID from the endorsement does not match the PIID in the quote |
| `ERROR_PIID_MISSING_IN_CORIM` | PIID field not found in the CoRIM |
| `ERROR_VALIDITY_INCONSISTENT` | Effective validity window is empty or inconsistent |
| `ERROR_OUT_OF_MEMORY` | Memory allocation failure |
| `ERROR_INTERNAL` | Unexpected internal library error |

Note: `IdentifyPlatformOwner` verifies the POE's signature, x5chain
structure, and PIID match. It does **not** anchor the signing certificate
chain to any external trust root, and does not check certificate
revocation — callers who need chain-of-trust verification should perform
it themselves against `output.signingCertChainPem` (this is exactly what
`poe-eval-tool id-owner --poe-trust-anchor` does on top of this library).

## Usage example

```cpp
#include <libintel-dcap-poe/intel_dcap_poe.hpp>
#include <cstddef>
#include <vector>

bool verify(const std::vector<std::byte>& corim, const std::vector<std::byte>& quote) {
    using namespace intel::dcap::poe;

    PoeInput input{.signedCorim = corim, .quote = quote};
    PoeOutput output{};

    const PoeStatus status = IdentifyPlatformOwner(input, output);
    if (status != PoeStatus::OK) {
        // handle failure; do not read `output`
        return false;
    }

    // output.ownerName, output.platformInstanceId, etc. are now valid
    return true;
}
```

## Building and linking

The library is built as part of the top-level CMake project (see the
[repository README](../README.md) for build instructions). It installs as:

- A public header: `include/libintel-dcap-poe/intel_dcap_poe.hpp`
- A self-contained static archive: `lib/libintel_dcap_poe_cxx.a` (already
  bundles its own dependencies, e.g. libcbor; linking against it only
  additionally requires OpenSSL's `libssl`/`libcrypto`)
- A pkg-config file: `libintel-dcap-poe-cxx.pc`
- A CMake package config, consumable via `find_package`

### Via pkg-config

```bash
g++ myapp.cpp $(pkg-config --cflags --libs libintel-dcap-poe-cxx) -o myapp
```

### Via CMake `find_package`

```cmake
find_package(libintel-dcap-poe REQUIRED COMPONENTS cxx)
target_link_libraries(myapp PRIVATE libintel-dcap-poe::cxx)
```

> Note: the library currently exposes a C++ ABI only; a stable C-ABI shared
> object is planned but not yet shipped in this package.

## License

This project is licensed under the BSD 3-Clause license. See
[License.txt](../License.txt) for details.
