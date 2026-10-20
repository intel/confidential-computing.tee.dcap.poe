# Intel® Platform Ownership Endorsement Generator (Intel® POE Generator)

A major step in Intel's [Platform Ownership Endorsement](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/platform-ownership-endorsements.html) flow is to extract platform identities and to generate signed POE structures.

This tool extracts Platform Instance IDs (PIIDs) from Platform Manifests, PCK Certificates,
or SGX/TD Quotes, and optionally Processor Registration IDs (PRID) from Platform Manifests.
It can also authenticate Platform Composition Manifests (PCMs) and check device-ID membership
against an operator-controlled inventory or script provider.

## Prerequisites

- Ensure that you have one of the following input files:
    * a file that includes the Platform Manifest, and the Platform Manifest should be a hex string
      format. For example, the output file from PCKIDRetrievalTool
    * a PEM-formatted PCK Certificate (or a certificate chain that includes the PCK Certificate)
    * an SGX/TD Quote that was generated on the target platform


## Build

For build instructions, see [BUILD.md](BUILD.md).

## Usage

### Basic

```
Usage:
  poe-gen-tool [--verbose] <command> [<args>]

  -v, --verbose  Show what is being done
  -h, --help     Show command help

Commands:
  extract      Extract PIID/PRID from pm, pck_cert, or quote
  generate     Generate the unsigned PoE context envelope (poe.ctx.cbor)
  derive-tbs   Derive COSE Sig_Structure (to-be-signed) bytes from poe.ctx.cbor
  cat-sig      Assemble the final signed CoRIM from poe.ctx.cbor + external
               raw ECDSA P-384 signature
  sign         Sign poe.ctx.cbor in-process with a local PEM key
               (ECDSA P-384 / SHA-384)
  genkey       Generate a debug P-384 chain (root + leaf) for local testing
  prepare      Run extract -> generate -> derive-tbs in one step (external-signing flow)
  issue        Run extract -> generate -> sign in one step (local in-process signing)
  print        Pretty-print any tool artefact (JSON or CBOR) for inspection
  verify-devid Verify device IDs from identifiers JSON or a PCM
  version      Show tool version

Global options:
  --verbose can be placed before or after <command>

Examples:
  poe-gen-tool extract    --help
  poe-gen-tool extract    --type pm        platform_manifest.bin
  poe-gen-tool extract    --type pck_cert  pck_cert.pem
  poe-gen-tool extract    --type quote     quote.dat
  poe-gen-tool generate   --signer-name "Intel Corp" --owner-name "ACME" \
                          --kid 000102...2E2F --out poe.ctx.cbor platform_identifiers.json
  poe-gen-tool derive-tbs --out poe.tbs.bin poe.ctx.cbor
  poe-gen-tool cat-sig    --sig poe.sig.bin --out poe.signed.corim poe.ctx.cbor
  poe-gen-tool sign       --signature-provider key:signer.key --out poe.signed.corim poe.ctx.cbor
  poe-gen-tool print      poe.signed.corim
  poe-gen-tool version
```

## Quick Start: One-Shot Commands

If you're new to this tool, **start with `issue` or `prepare`** — they are
the easiest way to get a signed CoRIM, because each combines several of the
individual commands below (`extract` → `generate` → `sign`/`derive-tbs`)
into a single invocation. Reach for the individual commands (`extract`,
`generate`, `derive-tbs`, `cat-sig`, `sign`) only when you need to inspect
or customize an intermediate artefact, or your signing flow doesn't fit the
two patterns below.

- **Have the private key on this machine?** Use **`issue`** — it produces
  the final signed CoRIM in one command.
- **Signing happens elsewhere** (HSM, external signing service, a different
  host)? Use **`prepare`**, sign the resulting `poe.tbs.cbor` file
  externally, then finish with `cat-sig`.

### `issue` Command

```
Usage:
  poe-gen-tool issue [--type <pm|pck_cert|quote>] [--deviceids]
                     [--config <file>] [-S|--signer-name <n>] [-O|--owner-name <o>]
                     [--kid <hex>] [-x|--x5chain <pem-bundle> | -K|--pubkey <pem>]
                     [--no-check-kid] [--strip-root] [--not-before <ts>]
                     [--not-after <ts> | --lifetime-days <n>]
                     [--refresh-uri <uri>] [--allow-validity-exceeds-chain=<bool>]
                     --signature-provider key:<pem> [-o|--out <file>] <input_file>

Options:
  -h, --help                    Show this help message
  -t, --type ARG                Type of the input_file (autodetected when omitted): pm | pck_cert | quote
  -d, --deviceids               Include the deviceIds (PRIDs) array (pm type only)
  -c, --config FILE             Config file (default: $POE_GEN_TOOL_CONFIG, then the
                                packaged location, then next to the executable)
  -S, --signer-name NAME        CoRIM signer name (overrides config; falls back to x5chain leaf CN)
  -O, --owner-name OWNER        Platform owner name (overrides config; falls back to signer-name)
      --kid HEX                 COSE Key Thumbprint (SHA-384) hex (96 chars); overrides config / auto-derivation
  -x, --x5chain FILE            PEM bundle (leaf first, root last); embedded as COSE x5chain (header 33)
  -K, --pubkey FILE             PEM signer public key; auto-derives --kid (XOR --x5chain)
      --no-check-kid            Skip cross-checking a supplied --kid against the signing key
      --strip-root              Drop trailing self-signed root cert from the embedded x5chain
      --not-before TS           Endorsement start (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ; default: invocation wall-clock)
      --not-after TS            Endorsement end (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ; XOR --lifetime-days)
      --lifetime-days N         Endorsement lifetime in days from not-before (XOR --not-after)
      --refresh-uri URI         Absolute URI for the protected header; may embed {PIID} token
      --allow-validity-exceeds-chain BOOL
                                When false, refuse to issue if rim-validity extends past the
                                chain (default: true -> emit one-shot WARN instead)
  -s, --signature-provider SPEC  Signing key, given as 'key:<pem>' (unencrypted EC P-384)
  -o, --out FILE                Write signed CoRIM to <file> (default: strip a
                                trailing `.ctx.cbor`/`.ctx` from <input_file> and
                                append `.signed.corim.cbor`)

Input:
  <input_file>    Platform Manifest / PCK cert / Quote

Examples:
  poe-gen-tool issue -x signer-chain.pem --signature-provider key:signer.key platform_manifest.bin
```

`issue` is a convenience orchestration of the **in-process signing** flow:
`extract` → `generate` → `sign`, run in a single invocation, producing the
final signed `COSE_Sign1` CoRIM directly. The `key:` provider takes a PEM EC
P-384 private key that MUST match the public key in `x5chain[0]`. For the
external-signer flow, use `prepare` + `cat-sig` instead.

All options that `generate` accepts (config file, signer identity, validity
window, refresh URI, etc.) are accepted here with the same semantics — see
the [`generate` command](#generate-command) and its
[Configuration File Format](#configuration-file-format) section below.

#### Exit codes

Same contract as `sign` (which `issue` embeds verbatim):

| Code | Meaning                                                          |
|:----:|--------------------------------------------------------------------|
|  0   | Success (CoRIM signed and self-verified)                         |
|  1   | Configured signer reached but returned non-zero, malformed/wrong-length signature, or output write failure |
|  2   | Missing/conflicting flags, unknown `--signature-provider` scheme, malformed input, key does not match leaf cert |
|  3   | Signature failed pre-assembly verification                       |
|  4   | Internal error                                                    |
|  5   | Signer timeout (reserved, not reachable while only `key:` ships)  |

### `prepare` Command

```
Usage:
  poe-gen-tool prepare [--type <pm|pck_cert|quote>] [--deviceids]
                       [--config <file>] [-S|--signer-name <n>] [-O|--owner-name <o>]
                       [--kid <hex>] [-x|--x5chain <pem-bundle> | -K|--pubkey <pem>]
                       [--no-check-kid] [--strip-root] [--not-before <ts>]
                       [--not-after <ts> | --lifetime-days <n>]
                       [--refresh-uri <uri>] [--allow-validity-exceeds-chain=<bool>]
                       [--out-ctx <file>] [--out-tbs <file>] <input_file>

Options:
  -h, --help                    Show this help message
  -t, --type ARG                Type of the input_file (autodetected when omitted): pm | pck_cert | quote
  -d, --deviceids               Include the deviceIds (PRIDs) array (pm type only)
  -c, --config FILE             Config file (default: $POE_GEN_TOOL_CONFIG, then the
                                packaged location, then next to the executable)
  -S, --signer-name NAME        CoRIM signer name (overrides config; falls back to x5chain leaf CN)
  -O, --owner-name OWNER        Platform owner name (overrides config; falls back to signer-name)
      --kid HEX                 COSE Key Thumbprint (SHA-384) hex (96 chars); overrides config / auto-derivation
  -x, --x5chain FILE            PEM bundle (leaf first, root last); embedded as COSE x5chain (header 33)
  -K, --pubkey FILE             PEM signer public key; auto-derives --kid (XOR --x5chain)
      --no-check-kid            Skip cross-checking a supplied --kid against the signing key
      --strip-root              Drop trailing self-signed root cert from the embedded x5chain
      --not-before TS           Endorsement start (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ; default: invocation wall-clock)
      --not-after TS            Endorsement end (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ; XOR --lifetime-days)
      --lifetime-days N         Endorsement lifetime in days from not-before (XOR --not-after)
      --refresh-uri URI         Absolute URI for the protected header; may embed {PIID} token
      --allow-validity-exceeds-chain BOOL
                                When false, refuse to issue if rim-validity extends past the
                                chain (default: true -> emit one-shot WARN instead)
      --out-ctx FILE            Write the unsigned ctx envelope to <file> (default: poe.ctx.cbor)
      --out-tbs FILE            Write the COSE Sig_Structure to <file> (default: poe.tbs.cbor)

Input:
  <input_file>    Platform Manifest / PCK cert / Quote

Examples:
  poe-gen-tool prepare platform_manifest.bin
  poe-gen-tool prepare -x signer-chain.pem --lifetime-days 365 platform_manifest.bin
```

`prepare` is a convenience orchestration of the default **external-signing**
flow: `extract` → `generate` → `derive-tbs`, run in a single invocation. It
produces the unsigned ctx envelope (`--out-ctx`) and the COSE
`Sig_Structure` bytes to sign externally (`--out-tbs`). Sign the `--out-tbs`
file with your external signer, then finish the flow with `cat-sig`.

All options that `generate` accepts (config file, signer identity, validity
window, refresh URI, etc.) are accepted here with the same semantics — see
the [`generate` command](#generate-command) and its
[Configuration File Format](#configuration-file-format) section below.

#### Exit codes

| Code | Meaning                                                      |
|:----:|--------------------------------------------------------------|
|  0   | Success (both ctx and tbs written)                           |
|  1   | Output write failure, as propagated from any constituent step |
|  2   | Bad/conflicting flags or malformed input, as propagated from `extract`/`generate`/`derive-tbs` |
|  4   | Internal error in the orchestration layer or any constituent step |

The class of the first failing step is what surfaces; subsequent steps are not run.

## Device-ID Verification

`verify-devid` is a separate operator-side check. To check a manifest before
signing, extract its identifiers with `--deviceids`, run `verify-devid`,
require exit code 0 **and** a `verified` result, then use the individual
`generate`/signing commands on the identifiers under your control.
`generate` consumes the PIID, not a verification authorization: it does not
require a successful check or trust saved annotations.

### `verify-devid` Command

```text
Usage:
  poe-gen-tool verify-devid [--type <identifiers|pcm>] [--config <file>]
      [--trusted-devid-provider <spec>]
      [--trusted-devid-provider-timeout <seconds>]
      [--pcm-trust-anchor <pem-file>] [--out <file>] <input_file>

Options:
  -h, --help                         Show command help
  -t, --type TYPE                    Force identifiers JSON or PCM (default: autodetect)
      --config FILE                  Config file; same search rules as generate
      --trusted-devid-provider SPEC  file:<path> or script:<absolute-executable-path>
      --trusted-devid-provider-timeout SECONDS
                                     Positive script timeout (default: 10 seconds)
      --pcm-trust-anchor FILE        PEM trust-anchor bundle for PCM authentication
  -o, --out FILE                     Write annotated identifiers JSON (default: stdout)
```

CLI values override the `verify-devid` configuration section. An explicit
CLI timeout requires a script provider.

```bash
poe-gen-tool extract --type pm --deviceids --out identifiers.json platform_manifest.bin
poe-gen-tool verify-devid --trusted-devid-provider file:inventory.txt \
  --out checked-identifiers.json identifiers.json
# Only continue after checking the exit status and the result annotation.
poe-gen-tool generate -x signer-chain.pem checked-identifiers.json

poe-gen-tool verify-devid --type pcm --pcm-trust-anchor pcm-roots.pem \
  --trusted-devid-provider file:inventory.txt --out checked-pcm.json pcm.json
```

#### Checks and trust boundaries

- **Identifiers input** requires a nonempty `deviceIds` array and a trusted
  provider. Every ID must be vouched for by the provider. The extracted
  PIID/Device ID mapping is not authenticated by this check.
- **PCM input** first authenticates the source: ECDSA P-384/SHA-384 signature,
  inline certificate-chain edges, PCM validity, and certificate validity at
  invocation time. `--pcm-trust-anchor` adds validation to an external PEM
  anchor bundle. Without it, the inline chain alone does not establish external
  trust. Revocation is never checked; arrange CRL/OCSP checks externally.
- PCM authentication establishes a **PCM-authenticated binding**, not
  operator-vouched membership. With a provider, membership is checked only
  after source authentication succeeds. Without a provider, a valid PCM
  produces `unverified` with ownership `skipped` and exit code 0.

#### File provider

`file:<path>` reads an operator-controlled inventory:

```text
# Device IDs in ascending lexical order
A1B2C3D4E5F60718293A4B5C6D7E8F90
B2C3D4E5F6071829304A5B6C7D8E9FA0
```

Each nonempty entry must be exactly 32 **uppercase** hex characters, sorted
in nondecreasing order. Duplicates are allowed. Blank lines and comments
starting with `#` in column one are ignored. Trailing whitespace is
accepted; leading whitespace on an entry is not. An empty inventory
vouches for no IDs. Protect the inventory against unauthorized changes.

#### Script provider and dropped privileges

This provider performs device-ID membership lookups.

`script:<absolute-executable-path>` executes the provider directly.
The provider reads a comma-separated list of canonical uppercase
Device IDs followed by a newline on stdin. It writes a comma-separated
subset of those IDs on stdout; an empty response vouches for none. No spaces,
comments, unrequested IDs, or other stdout diagnostics are allowed. Use stderr
for logs; stderr is inherited by the script process.

Provider exit status `0` means complete membership and `3` means incomplete
membership. Both statuses are accepted; the returned ID set determines the
verdict. Other statuses, malformed output, signals, or execution failures yield
command exit code 1. A timeout also yields 1.
The timeout defaults to 10 seconds; configure it with
`--trusted-devid-provider-timeout` or `verify-devid.script.timeout-seconds`.
Only `HOME`, `PATH`, and explicitly configured `passthrough-env` variables
are forwarded from the tool's environment.

Before executing the provider, the tool attempts to drop the child process's
privileges to the `nobody` account and its primary group, and clear supplementary
groups. If it lacks permission to switch identity or clear groups, verification
fails without executing the provider. This can happen when running as an
arbitrary non-root user.

**Running `poe-gen-tool` as root to work around this failure is not recommended.**
Instead, start the tool with the required identity and groups already set.
On Linux with `setpriv` from util-linux, use the following command; `setpriv`
drops privileges before starting `poe-gen-tool`:

```bash
sudo setpriv \
  --reuid=nobody --regid="$(id -g nobody)" --clear-groups \
  poe-gen-tool verify-devid \
  --trusted-devid-provider script:/usr/local/libexec/poe-device-provider \
  /srv/poe/platform-identifiers.json
```

The executable, its interpreter and parent directories, input, and any
config/anchor files must be accessible to `nobody`. An `--out` destination
must also be writable by that account.

Keep the provider and trusted inventory/configuration non-writable by
`nobody`; do not solve access errors by making credentials world-readable.
Provision any provider credentials deliberately for this execution identity.
The tool sets `no_new_privs`, limits execution time and stdout, and
cleans up its child process group. It is **not** filesystem or network
isolation; the provider remains trusted operator-controlled code.

#### Output and exit codes

`verify-devid` emits JSON. This example shows authenticated PCM input with
an external trust anchor and a file provider:

```jsonc
{
  "syntaxVersion": 1,
  "platformInstanceId": "AABBCCDDEEFF00112233445566778899",
  "deviceIds": [
    "00112233445566778899AABBCCDDEEFF"
  ],
  "deviceIdProvenanceVerification": {
    "result": "verified", // verified: every ID vouched for;
                          // rejected: at least one not vouched for;
                          // unverified: PCM authenticated but no membership provider configured.
    "verifiedAt": "2026-10-19T12:00:00Z", // Invocation timestamp in RFC 3339 UTC.
    "checks": {
      "sourceAuthenticity": {
        "outcome": "pass", // pass for authenticated PCM;
                           // not-applicable for identifiers.
                           // PCM authentication failure stops the command
                           // without annotated output.
        "mechanism": "pcm-signature", // none for identifiers.
        "revocation": "manual", // Check externally; not-applicable for identifiers.
        "certChainAnchorVerified": true, // false without an external trust anchor;
                                         // absent for identifiers input.
        "signingCertChainPem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
          // Inline signing chain as PEM (abbreviated here); absent for identifiers input.
      },
      "ownership": {
        "outcome": "pass", // pass: every ID vouched for;
                           // fail: at least one not vouched for;
                           // skipped: PCM input with no membership provider.
        "mechanism": "file" // file or script: provider used;
                            // none: membership check skipped.
      }
    }
  }
}
```

This is **unsigned audit/handoff data, not transferable trust**.

| Code | Meaning |
|:----:|---------|
| 0 | All IDs vouched for (`verified`), or PCM authenticated without a provider (`unverified`) |
| 1 | Provider execution/read/protocol/timeout failure, or output write failure |
| 2 | Invalid options/config/input/inventory, missing required mapping/provider, or PCM authentication failure |
| 3 | Provider did not vouch for every ID (`rejected`) |
| 4 | Internal error |

Completed verification writes annotated output even for rejection (code 3).
Failures before completion do not publish it. `--out` is written atomically;
without it JSON goes to stdout and diagnostics go to stderr. Treat a
nonzero exit status as failure even if output was produced.

## Individual Commands

The commands below are the building blocks `issue` and `prepare` combine
above. Use them directly when you need to inspect, customize, or replace an
intermediate step (e.g. sign externally, or re-run just one stage).

### `extract` Command

```
Usage:
  poe-gen-tool extract [--type <pm|pck_cert|quote>] [--out <file>] [--deviceids] <input_file>

  -h, --help         Show this help message
  -t, --type arg     Type of the input_file (autodetected when omitted). One of:
                       pm       : for platform manifest (Base16 format)
                       pck_cert : for PCK certificate (PEM format)
                       quote    : for quote
  -o, --out FILE     Write JSON output to <file> instead of stdout
  -d, --deviceids    Include the deviceIds (PRIDs) array in the output (pm
                     type only). Default omits PRIDs from the JSON.

Examples:
  poe-gen-tool extract platform_manifest.bin
  poe-gen-tool extract --type pm platform_manifest.bin --verbose
  poe-gen-tool extract --type pck_cert pck_cert.pem
  poe-gen-tool extract --type quote --deviceids quote.dat

Global options:
  --verbose, -v   Show what is being done (can be placed before or after 'extract')
```

#### Exit codes

| Code | Meaning                                                          |
|:----:|--------------------------------------------------------------------|
|  0   | Success                                                          |
|  1   | Output write failure (`--out` path unwritable)                   |
|  2   | Unreadable/missing file, bad/unrecognised `--type`, malformed source, unsupported quote version |
|  4   | Internal error                                                   |

The output includes a `syntaxVersion` field (currently `1`) that identifies the format version.
Consumers should check this value before parsing to ensure compatibility with the expected format.

A formal JSON Schema is provided at [`schemas/extract-output.schema.json`](schemas/extract-output.schema.json).
You can use it to validate output programmatically, for example with any JSON Schema 2020-12 compliant validator.

#### Parsing guidance

- **Always check `syntaxVersion` first.**
  If the value is higher than what your code supports, handle it gracefully (e.g., warn and skip, or fail with a clear message).

- **Ignore unknown fields.**
  The schema permits additional properties.
  Future tool releases may add new optional fields without bumping the syntax version.
  Consumers must accept and ignore fields they do not recognize — use field-presence checks (e.g., `json.contains("fieldName")`) rather than version comparisons to discover optional data.

- **When `syntaxVersion` increments:**
  Only breaking changes cause a version bump — for example, removing a field, renaming a field, or changing a field's type or semantics.
  As long as `syntaxVersion` remains at the value your code was written for, your parser will continue to work even if new fields appear in the output.

- **Required fields by extraction type:**

  | Field                | `--type pm`             | `--type pck_cert` | `--type quote` |
  |----------------------|:-----------------------:|:-----------------:|:--------------:|
  | `syntaxVersion`      | present                 | present           | present        |
  | `platformInstanceId` | present                 | present           | present        |
  | `deviceIds`          | only with `--deviceids` | absent            | absent         |

#### Example outputs

Result for extraction from PCK Certificate or SGX/TD Quote:

```json
{
  "syntaxVersion": 1,
  "platformInstanceId": "0A0B0C0D0E0F101112131415161718FF"
}
```

Result for extraction from Platform Manifest:

```json
{
  "syntaxVersion": 1,
  "platformInstanceId": "0A0B0C0D0E0F101112131415161718FF",
  "deviceIds": [
    "A1B2C3D4E5F60718293A4B5C6D7E8F90",
    "B2C3D4E5F6071829304A5B6C7D8E9FA0"
  ]
}
```

### `generate` Command

```
Usage:
  poe-gen-tool generate [--config <file>] [-S|--signer-name <n>] [-O|--owner-name <o>]
                        [--kid <hex>] [-x|--x5chain <pem-bundle> | -K|--pubkey <pem>]
                        [--no-check-kid] [--strip-root] [--not-before <ts>]
                        [--not-after <ts> | --lifetime-days <n>]
                        [--refresh-uri <uri>] [--allow-validity-exceeds-chain=<bool>]
                        [-o|--out <file>] <platform_identifiers.json>

Options:
  -h, --help                    Show this help message
  -c, --config FILE             Config file (default: $POE_GEN_TOOL_CONFIG, then the
                                packaged location, then next to the executable)
  -S, --signer-name NAME        CoRIM signer name (overrides config; falls back to x5chain leaf CN)
  -O, --owner-name OWNER        Platform owner name (overrides config; falls back to signer-name)
      --kid HEX                 COSE Key Thumbprint (SHA-384) hex (96 chars); overrides
                                config / auto-derivation
  -x, --x5chain FILE            PEM bundle (leaf first, root last); embedded as COSE
                                x5chain (header 33)
  -K, --pubkey FILE             PEM signer public key; auto-derives --kid (XOR --x5chain)
      --no-check-kid            Skip cross-checking a supplied --kid against the signing key
      --strip-root              Drop trailing self-signed root cert from the embedded x5chain
      --not-before TS           Endorsement start (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ;
                                default: invocation wall-clock)
      --not-after TS            Endorsement end (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ;
                                XOR --lifetime-days)
      --lifetime-days N         Endorsement lifetime in days from not-before (XOR --not-after)
      --refresh-uri URI         Absolute URI for the protected header; may embed {PIID} token
      --allow-validity-exceeds-chain BOOL
                                When false, refuse to issue if rim-validity extends past the
                                chain (default: true -> emit one-shot WARN instead)
  -o, --out FILE                Write tagged ctx envelope to <file> (default: <input_basename>.ctx.cbor)

Input:
  <platform_identifiers.json>  JSON object produced by `poe-gen-tool extract`,
                               must contain `syntaxVersion: 1` and `platformInstanceId`.

Examples:
  poe-gen-tool generate platform_identifiers.json
  poe-gen-tool generate -S "Intel Corp" -O "My Org" --kid <96-hex> platform_identifiers.json
  poe-gen-tool generate -x signer-chain.pem --lifetime-days 365 platform_identifiers.json
  poe-gen-tool generate -x chain.pem --refresh-uri 'https://corim.example.com/{PIID}' platform_identifiers.json
  poe-gen-tool generate --config gen.yml platform_identifiers.json
  # CLI flags override the config file:
  poe-gen-tool generate --config gen.yml --owner-name "Override Owner" platform_identifiers.json
```

Exactly one of `--x5chain` / `--pubkey` (or the matching config keys) is
usually required to identify the signing key; both may be omitted only when
`--kid`, `--signer-name`, and `--owner-name` are all supplied explicitly.
`--x5chain` is preferred over `--pubkey` when a full chain is available — it
binds the ctx envelope to the chain, CN-derived signer-name, and owner at
the earliest point. Supplying only `--pubkey` (or neither flag) produces a
ctx envelope carrying the `x5chain-deferred` marker; the chain must then be
supplied later via `cat-sig --x5chain` or `sign --x5chain`.

#### Output: `poe.ctx.cbor`

The `generate` command writes the **unsigned PoE context envelope**:

```cddl
poe-ctx = {
  0 : bstr,  ; protected-bstr  — CBOR-encoded COSE protected header map
  1 : bstr,  ; payload-bstr    — CBOR-encoded #6.501-tagged CoRIM
}
```

A formal CDDL schema is provided at [`schemas/poe-ctx.cddl`](schemas/poe-ctx.cddl).

This file is the **pre-signing artifact**. The `derive-tbs` sub-command
consumes this envelope to derive the COSE `Sig_structure` bytes that an
external signer must sign. The `cat-sig` sub-command then folds the
resulting raw signature back into a final `COSE_Sign1`-tagged CoRIM.

#### Configuration File Format

When `--config FILE` is supplied (or the tool resolves a default via
`$POE_GEN_TOOL_CONFIG` / the packaged location / next to the executable),
the tool reads a single YAML 1.2 mapping. Unknown top-level sections or keys
are rejected (all violations reported together in one pass). Supported CLI
flags override their corresponding config fields; settings such as script
environment passthrough are config-only:

```yaml
# Required. Selects the configuration schema; only `1` is accepted.
config-schema-version: 1

signer:
  # Falls back to the x5chain leaf subject CN when omitted.
  name: "Intel Corporation"
  # COSE key-id: hex SHA-384 of the signing public key (96 hex chars), or
  # "auto" to derive it from x5chain/pubkey below.
  kid: "auto"
  # Mutually exclusive signer-identity source.
  # x5chain: "/path/to/chain.pem"   # PEM bundle, leaf first, root last
  # pubkey:  "/path/to/signer_pub.pem"

endorsement:
  # CoMID tee.owner-name (mval -401). Default: <signer.name>.
  owner-name: "My Platform Owner"
  # lifetime-days and not-after are mutually exclusive.
  not-before:    null          # RFC 3339 timestamp; null = generation time.
  lifetime-days: 1825          # optional, ~P5Y; default 1825. XOR not-after.
  # not-after:  "2031-01-01T00:00:00Z"
  # refresh-uri: "https://example.com/corim/{PIID}"   # may embed {PIID}

# Used only by verify-devid, not by prepare/issue/generate.
verify-devid:
  trusted-devid-provider: "file:/srv/poe/inventory.txt"
  # pcm-trust-anchor: "/srv/poe/pcm-roots.pem"
  # For script:/absolute/path instead of file:, see the dropped-privilege example.
  script:
    timeout-seconds: 10
    passthrough-env: []        # HOME and PATH are already forwarded
```

A fully-commented template ships alongside the tool at
[`poe-gen-tool.cfg.sample`](poe-gen-tool.cfg.sample). Copy it to
`poe-gen-tool.cfg` and edit it:

```bash
cp poe-gen-tool/poe-gen-tool.cfg.sample ./poe-gen-tool.cfg
$EDITOR ./poe-gen-tool.cfg
```

Note: the repository intentionally does **not** ship a ready-to-load
`poe-gen-tool.cfg` — only the `.sample`. This avoids accidentally signing a
production CoRIM with placeholder credentials when the tool is run from the
source tree.

#### Exit codes

| Code | Meaning                                                          |
|:----:|--------------------------------------------------------------------|
|  0   | Success (unsigned ctx envelope written)                          |
|  1   | Output write failure (`--out` path unwritable, disk full)        |
|  2   | Bad/conflicting flags, malformed identifiers JSON, unrecognised syntaxVersion, missing PIID, x5chain/pubkey key mismatch with config |
|  4   | Internal error                                                   |


### `derive-tbs` Command

```
Usage:
  poe-gen-tool derive-tbs [--out <file>] <poe.ctx.cbor>

Options:
  -h, --help        Show this help message
  -o, --out FILE    Output path for the TBS bytes (default: strips a trailing
                    `.ctx.cbor` from the input name and appends `.tbs.cbor`,
                    e.g. `poe.ctx.cbor` -> `poe.tbs.cbor`)

Input:
  <poe.ctx.cbor>    Unsigned PoE context envelope produced by `generate`.

Examples:
  poe-gen-tool derive-tbs poe.ctx.cbor
  poe-gen-tool derive-tbs --out poe.tbs.bin poe.ctx.cbor
```

`derive-tbs` extracts the protected header and payload byte-strings from a
`poe.ctx.cbor` envelope and writes the COSE `Sig_Structure` (RFC 9052 §4.4)
bytes that an external signer must consume:

```cddl
Sig_Structure = [
  context        : "Signature1",
  body_protected : bstr,   ; protected-bstr from poe.ctx.cbor (key 0)
  external_aad   : bstr,   ; empty bstr (h'') — no AAD for PoE
  payload        : bstr    ; payload-bstr from poe.ctx.cbor (key 1)
]
```

The output file contains the CBOR-encoded `Sig_Structure` and is intended
to be fed directly to a signer which must compute `SHA-384` over the bytes 
and produce a raw `r || s` ECDSA P-384 signature (96 bytes total). 
The resulting signature is folded back into a `COSE_Sign1` CoRIM by the
`cat-sig` sub-command.

Example external signing with OpenSSL:

```bash
poe-gen-tool derive-tbs poe.ctx.cbor                       # → poe.tbs.cbor
openssl dgst -sha384 -sign signer_key.pem \
             -out signature.der poe.tbs.cbor               # DER signature

# COSE requires raw r||s, not DER; convert (P-384 -> two 48-byte halves):
openssl asn1parse -inform DER -in signature.der \
  | awk -F: '/INTEGER/ {h=$NF; sub(/^0+/,"",h); while(length(h)<96) h="0" h; print h}' \
  | xxd -r -p \
  > signature.raw
```

Existing destination files are overwritten silently.

#### Exit codes

| Code | Meaning                                                      |
|:----:|--------------------------------------------------------------|
|  0   | Success                                                      |
|  1   | Output write failure                                         |
|  2   | Malformed ctx envelope, ctx-syntax-version mismatch          |
|  4   | Internal error                                               |


### `cat-sig` Command

```
Usage:
  poe-gen-tool cat-sig --sig <file> [-x|--x5chain <pem>] [--out <file>] <poe.ctx.cbor>

Options:
  -h, --help        Show this help message
  -s, --sig FILE    Raw 96-byte ECDSA P-384 signature (r||s) from the external
                    signer, over the `derive-tbs` output. DER-encoded signatures
                    are rejected (raw only in this phase).
  -x, --x5chain FILE  Signer cert chain PEM (leaf first). Required when the
                    ctx envelope was built with `generate --pubkey` (x5chain
                    deferred); otherwise overrides the chain already embedded
                    in the ctx envelope (the leaf public key must match).
  -o, --out FILE    Output path for the signed CoRIM
                    (default: strip a trailing `.ctx.cbor`/`.ctx` from
                    <poe.ctx.cbor> and append `.signed.corim.cbor`)

Input:
  <poe.ctx.cbor>    Context envelope produced by `generate`. MUST embed an
                    x5chain (use `generate --x5chain ...`) or have one
                    supplied via --x5chain; cat-sig will refuse to run
                    without a chain from either source.

Examples:
  poe-gen-tool cat-sig --sig poe.sig.bin poe.ctx.cbor
  poe-gen-tool cat-sig --sig poe.sig.bin --out poe.signed.corim poe.ctx.cbor
  poe-gen-tool cat-sig --sig poe.sig.bin --x5chain signer-chain.pem poe.ctx.cbor
```

`cat-sig` assembles the final, wire-format untagged `COSE_Sign1` (RFC 9052):

```cddl
COSE_Sign1 = [
  protected   : bstr,            ; protected-bstr from poe.ctx.cbor (key 0)
  unprotected : { 33 => x5chain }, ; RFC 9360 §2 x5chain (key 33), copied
                                   ; from poe.ctx.cbor (key 2)
  payload     : bstr,            ; payload-bstr from poe.ctx.cbor (key 1)
  signature   : bstr             ; raw 96-byte ECDSA P-384 r||s
]
```

Before writing any output, `cat-sig` **verifies** the supplied signature
against the leaf certificate (`x5chain[0]`) using `ECDSA P-384 / SHA-384`.
If verification fails the command exits with a policy failure and **no
output file is created** — this protects you from shipping a CoRIM the
verifier would reject.

End-to-end signing flow:

```bash
poe-gen-tool derive-tbs poe.ctx.cbor                        # → poe.tbs.cbor
openssl dgst -sha384 -sign signer_key.pem \
             -out poe.sig.der poe.tbs.cbor                 # DER signature
# Convert DER to raw r||s (see the openssl example above under derive-tbs), then:
poe-gen-tool cat-sig --sig poe.sig.raw --out poe.signed.corim poe.ctx.cbor
```

Existing destination files are overwritten silently.

#### Exit codes

| Code | Meaning                                                          |
|:----:|------------------------------------------------------------------|
|  0   | Success (signature verified, signed CoRIM written)               |
|  1   | Output write failure                                              |
|  2   | Malformed ctx, wrong-length/DER-encoded signature file, missing `--x5chain` when required, x5chain leaf pubkey mismatch |
|  3   | Pre-assembly signature verification failed                       |
|  4   | Internal error                                                    |


### `sign` Command

```
Usage:
  poe-gen-tool sign --signature-provider key:<pem> [-x|--x5chain <pem>] [--out <file>] <poe.ctx.cbor>

Options:
  -h, --help                     Show this help message
  -s, --signature-provider SPEC  Signing key as 'key:<pem>' (unencrypted EC
                                 P-384). The key file MUST NOT be readable by
                                 group or other (chmod 600).
  -x, --x5chain FILE             Signer cert chain PEM (leaf first). Required
                                 when the ctx envelope was built with
                                 `generate --pubkey` (x5chain deferred);
                                 otherwise overrides the chain already
                                 embedded in the ctx envelope (the leaf
                                 public key must match).
  -o, --out FILE                 Output path for the signed CoRIM
                                 (default: strip a trailing `.ctx.cbor`/`.ctx`
                                 from <poe.ctx.cbor> and append `.signed.corim.cbor`)

Input:
  <poe.ctx.cbor>    Context envelope produced by `generate`. MUST embed an
                    x5chain (use `generate --x5chain ...`) or have one
                    supplied via --x5chain; sign will refuse to run without
                    a chain from either source.

Examples:
  poe-gen-tool sign --signature-provider key:signer.key poe.ctx.cbor
  poe-gen-tool sign --signature-provider key:signer.key --out poe.signed.corim poe.ctx.cbor
  poe-gen-tool sign --signature-provider key:signer.key --x5chain signer-chain.pem poe.ctx.cbor
```

`sign` is the in-process counterpart of the `derive-tbs` + `cat-sig` pair:
it reads the unsigned `poe.ctx.cbor`, signs it locally with ECDSA P-384 / SHA-384
using the supplied PEM key, and writes the same wire-format untagged
`COSE_Sign1` CoRIM that `cat-sig` would produce.

Use `sign` when the private key material is available on the same host
running the tool. When the key lives in an external signer (the key file
is never present on this host, or it sits behind an external API), use the
`derive-tbs` + `cat-sig` flow instead.

Before signing, the tool verifies that the supplied private key matches the
public key in `x5chain[0]`; on mismatch it exits with code 1 and writes no
output. After signing, the produced signature is self-verified against the
leaf cert as an extra safety net.

Encrypted PEM private keys are **refused** with a clear error message;
decrypt the key first (`openssl pkey -in signer.key.enc -out signer.key`)
or use the external-signer flow.

Existing destination files are overwritten silently.

#### Exit codes

| Code | Meaning                                                          |
|:----:|------------------------------------------------------------------|
|  0   | Success (CoRIM signed and self-verified)                         |
|  1   | Configured signer reached but returned non-zero, malformed/wrong-length signature, or output write failure |
|  2   | Missing/conflicting flags, unknown `--signature-provider` scheme, malformed ctx, ctx-version mismatch, signer's public key mismatched against the shipping-chain leaf pubkey |
|  3   | Signature failed pre-assembly verification                       |
|  4   | Internal error                                                    |
|  5   | Signer timeout (reserved, not reachable while only `key:` ships)  |

### `genkey` Command

```
Usage:
  poe-gen-tool genkey [--subject <cn>] [--days <n>] [--out-key <file>] [--out-chain <file>]

Options:
  -h, --help              Show this help message
      --subject CN        Leaf CN body; the tool prepends "[DEBUG] " (default: POE Test Signer)
      --days N            Validity in days for both root and leaf (default: 365, must be > 0)
      --out-key FILE      Write leaf private key to <file> (default: signer.key)
      --out-chain FILE    Write leaf+root PEM bundle to <file> (default: signer.chain.pem)

Examples:
  poe-gen-tool genkey
  poe-gen-tool genkey --subject "My Lab Signer" --days 30
  poe-gen-tool genkey --out-key lab.key --out-chain lab.chain.pem
```

`genkey` generates a self-signed, 2-element ES384 (ECDSA P-384) certificate
chain **for local debug/testing use only**. Both subjects carry a
`"[DEBUG] "` prefix and the root CN is fixed to `"[DEBUG] POE Test Root"`, so
the resulting chain is never mistaken for a production one. The root private
key is generated in memory, used only to sign the leaf, and wiped—it is
never written to disk; only the leaf private key is written (`--out-key`).

The output chain (`--out-chain`) is leaf-first followed by the self-signed
root, ready to be passed directly to `generate --x5chain`. Existing
output files are overwritten silently; the leaf key file is always written
with mode `0600`.

#### Exit codes

| Code | Meaning                                                      |
|:----:|--------------------------------------------------------------|
|  0   | Success (key and certificate written)                        |
|  1   | Output write failure mid-emit                                |
|  2   | Bad flags (e.g. non-positive `--days`), unwritable output path |
|  4   | Internal error (key-generation library failure)               |

`genkey` does not allocate exit code `3` (no policy decision is made).

> `prepare` and `issue` — the one-shot commands that combine `extract` +
> `generate` (+ `derive-tbs` / `sign`) — are documented in
> [Quick Start: One-Shot Commands](#quick-start-one-shot-commands) above,
> since most users should reach for those first.

### `print` Command

```
Usage:
  poe-gen-tool print [--type <identifiers|ctx|tbs|signed-corim|pcm>] [--json] <input_file>

Options:
  -h, --help        Show this help message
  -t, --type ARG    Artefact family of <input_file> (autodetected when
                    omitted). One of:
                      identifiers  : platform_identifiers.json (from extract)
                      ctx          : poe.ctx.cbor (unsigned ctx envelope)
                      tbs          : poe.tbs.cbor (COSE Sig_Structure)
                      signed-corim : poe.signed.corim (COSE_Sign1)
                      pcm          : Platform Composition Manifest JSON
  -j, --json        Emit a machine-readable JSON object instead of
                    pretty-printed text

Examples:
  poe-gen-tool print platform_identifiers.json
  poe-gen-tool print poe.ctx.cbor
  poe-gen-tool print --type signed-corim poe.signed.corim
  poe-gen-tool print --json poe.signed.corim
```

`print` is a read-only inspector for every artefact the tool produces or
consumes. It never modifies its input and performs **no** PKIX path or trust
validation — it simply decodes the artefact and surfaces its salient fields.

When `--type` is omitted the artefact family is auto-detected by sniffing the
content (JSON object/array vs. CBOR tag/shape). Supplying `--type` forces a
strict decode against that family; a structural mismatch is reported as an
input error (exit code 2) rather than silently falling back.

For a PCM, `print` shows parsed body fields, signature byte count, and
issuer certificate subjects. Displaying these fields does not authenticate
the PCM; use `verify-devid` for that.

For a `signed-corim` the tool surfaces the COSE algorithm, `kid`, signer
name, refresh URI, the `x5chain` subject CNs (in order), the CoRIM validity
window, the platform-id and owner — and flags a `[DEBUG]` leaf certificate.
The platform-id (PIID) is always rendered as uppercase, unseparated hex.

With `--json` the command writes a single JSON object whose `kind` field
names the detected artefact family; this is the machine-readable counterpart
of the default pretty-printed rendering and keeps `stdout` free of any
progress chatter (use `--verbose` to send diagnostics to `stderr`).

#### Exit codes

| Code | Meaning                                                          |
|:----:|------------------------------------------------------------------|
|  0   | Success (artefact decoded and printed)                           |
|  2   | Input error (missing/unreadable file, malformed artefact,        |
|      | `--type` mismatch, CLI usage error)                              |
|  4   | Internal error (unexpected rendering failure)                    |


## License

This project is licensed under the BSD 3-Clause license. See
[License.txt](../License.txt) for details.
