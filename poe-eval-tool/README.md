# Intel® Platform Ownership Endorsement Evaluator (Intel® POE Evaluator) - Tool

`poe-eval-tool` verifies a signed Platform Ownership Endorsement (POE)
CoRIM against a TEE quote and identifies the endorsed platform owner. It is
the relying-party counterpart of `poe-gen-tool`.

Core POE verification is implemented by [`poe-eval-lib`](../poe-eval-lib/README.md);
this tool is a CLI wrapper around that library, adding trust anchor
verification, config-file support, and structured (JSON/human-readable)
output.

## Build

This tool is built as part of the top-level CMake project. From the repository
root:

```bash
make                 # release build of every component (poe-gen-tool, poe-eval-tool, ...)
make test             # build + run all unit tests
```

See the [repository README](../README.md#build) for the common `make`
targets (debug builds, packaging, coverage), or
[poe-gen-tool/BUILD.md](../poe-gen-tool/BUILD.md) for the equivalent `cmake`
invocations (run from the repository root, swapping the `--target` for this
tool's own targets, e.g. `poe-eval-tool` / `PoeEvalToolTests`).

## Usage

```
Usage:
  poe-eval-tool [--verbose] <command> [<args>]

Commands:
  id-owner    Verify a signed POE CoRIM against a TEE quote and identify the platform owner
  print       Pretty-print a POE CoRIM or a TEE quote for inspection
  version     Show tool version
```

### `id-owner` Command

```
Usage:
  poe-eval-tool id-owner --poe <file> -r <file> [options]

Options:
  -p, --poe FILE                    Path to signed POE CoRIM file (required)
  -r, --reference-quote FILE        Path to TEE Quote file (required)
  -A, --poe-trust-anchor VALUE      Trust material for the signing certificate chain:
                                    a PEM CA file, a directory of trusted certs
                                    (one PEM certificate per regular file), or a SHA-256
                                    fingerprint (hex, colon/space separators allowed)
                                    of the expected root certificate
  -T, --verification-timestamp TS   RFC 3339 timestamp to evaluate validity against
                                    (default: current time)
  -o, --cert-out FILE               Write the signing certificate chain (PEM) to <file>
      --no-chain-out                Suppress signing certificate chain output (requires
                                    a trust anchor to be in effect; see Notes)
      --no-check-kid                Disable cross-checking the CoRIM's key identifier
                                    (kid) against the SHA-384 COSE Key Thumbprint of the
                                    signing public key
  -j, --json                        Emit a single machine-readable JSON object on stdout
  -v, --verbose                     Raise stderr verbosity; repeat for more detail (see table below)
      --config FILE                 Config file path (see Configuration below)
  -h, --help                        Show this help message

Notes:
  --cert-out and --no-chain-out are mutually exclusive.
  --no-chain-out requires a trust anchor to be in effect (via --poe-trust-anchor
  or the config file's trust.poe-trust-anchor).

  -v is repeatable; only two repeats change behavior:

  | Flags       | Level | What you see on stderr        |
  |-------------|:-----:|--------------------------------|
  | (none)      | warn  | Warnings and errors only (default) |
  | -v          | info  | + progress/informational messages |
  | -vv (or more) | debug | + verbose diagnostic detail   |

Examples:
  poe-eval-tool id-owner --poe poe.signed.corim --reference-quote quote.dat
  poe-eval-tool id-owner --poe poe.signed.corim -r quote.dat \
                         --poe-trust-anchor poe-root.pem
  poe-eval-tool id-owner --poe poe.signed.corim -r quote.dat \
                         --poe-trust-anchor AA:BB:CC:...:FF --json
```

`id-owner` performs the following checks. Verification failures stop the
command; `kid` mismatch is warning-only:

1. Parses the signed CoRIM and verifies its `ESP384` (`-51`) or legacy
   `ES384` (`-35`) signature against the embedded `x5chain`.
2. Cross-validates the Platform Instance ID (PIID) between the CoRIM
   endorsement and the supplied quote.
3. (Unless `--no-check-kid` is given) cross-checks the CoRIM's `kid`
   (COSE key identifier) against the SHA-384 COSE Key Thumbprint of the
   signing public key, warning on mismatch without failing the command.
4. If `--poe-trust-anchor` is supplied (directly or via config), anchors the
   signing certificate chain to that trust material. **Certificate
   revocation status (CRL/OCSP) is not checked** — a warning is printed
   unless suppressed (see Notes below).
5. Checks that the verification timestamp falls within the POE's effective
   validity window (the intersection of the CoRIM's stated validity and the
   signing certificate chain's own validity).

On success, the tool prints the identified owner name, signer name,
platform instance ID, and validity window (human-readable text by default,
or a single JSON object with `--json`). On failure, it prints a structured
error (`errorCode`, `errorClass`, `message`) and exits with a non-zero
[exit code](#exit-codes).

#### Success output fields (`--json`)

| Field | Type | Always present? | Description |
|---|---|:---:|---|
| `status` | string | yes | Always `"ok"` on success |
| `ownerName` | string | yes | Endorsed platform owner |
| `signerName` | string | yes | CoRIM signer name |
| `platformInstanceId` | string | yes | Cross-validated PIID, uppercase unseparated hex |
| `endorsementNotBefore` / `endorsementNotAfter` | string (RFC 3339, UTC) | yes | Validity window recorded in the CoRIM |
| `effectiveNotBefore` / `effectiveNotAfter` | string (RFC 3339, UTC) | yes | Effective window (CoRIM validity ∩ signing chain validity) |
| `verificationTimestamp` | string (RFC 3339, UTC) | yes | The timestamp validity was evaluated against (`--verification-timestamp` or current time) |
| `certChainAnchorVerified` | bool | yes | `true` only when `--poe-trust-anchor` (or the config equivalent) was supplied and the chain anchored successfully |
| `refreshUri` | string | only if present in the CoRIM | Optional refresh URI from the protected header |
| `signingCertChainPem` | string | unless `--no-chain-out` | PEM signing certificate chain (same content `--cert-out` writes to a file) |

The human-readable (non-`--json`) rendering shows the same information under
friendlier labels (`PIID`, `Platform Owner`, `CoRIM Signer`, `Anchored: yes/no`, etc.).

#### Failure output fields (`--json`)

| Field | Type | Description |
|---|---|---|
| `status` | string | Always `"error"` |
| `error` | string | Short machine-readable status name (e.g. `ERROR_SIGNATURE_INVALID`) |
| `errorCode` | int | Numeric status code (see [`poe-eval-lib`](../poe-eval-lib/README.md#status-codes) and this tool's own input/operational errors) |
| `errorClass` | string | Coarse category (e.g. `policy`, `input`, `operational`, `internal`) matching the [exit code](#exit-codes) |
| `message` | string | Human-readable diagnostic |

Some failures (e.g. a PIID mismatch) may include additional fields beyond
the five above to pinpoint the mismatch; treat `errorCode`/`errorClass` as
the stable contract and any extra fields as diagnostic-only.

#### Suppressing trust-verification warnings

Some warnings emitted during chain anchoring (e.g. "revocation status is
not checked") can be silenced by setting the environment variable:

```bash
export POE_NO_TRUST_VERIFICATION_WARNINGS=1
```

### `print` Command

```
Usage:
  poe-eval-tool print <input_file> [options]

Options:
  -t, --type <poe|quote>  Override type autodetection
  -j, --json               Emit a single well-formed JSON object on stdout
  -h, --help               Show this help message

Examples:
  poe-eval-tool print poe.signed.corim
  poe-eval-tool print --json quote.dat
```

`print` is a read-only inspector for a signed POE CoRIM or a TEE quote. It
performs no trust or PKIX path validation — it simply decodes the artefact
and surfaces its salient fields. When `--type` is omitted, the artefact
kind is auto-detected from the file's content.

### `version` Command

Prints the tool's version string.

## Configuration

The tool reads an optional YAML configuration file. CLI flags always
override values from the config file. No config file is required — every
setting has a sane built-in default, and `--poe-trust-anchor` can be passed
directly on the CLI instead.

The config file path is resolved in this order (first match wins):

1. `--config FILE` on the CLI.
2. `$POE_EVAL_TOOL_CONFIG` environment variable, if set and the file exists.
3. The packaged default location (only in installed `.deb`/`.rpm` builds):
   `/etc/opt/intel/poe-eval-tool/poe-eval-tool.cfg`.
4. A file named `poe-eval-tool.cfg` sitting next to the `poe-eval-tool`
   executable (standalone/tarball builds only).

If none of these resolve to an existing file, the tool runs entirely off
CLI flags and built-in defaults — this is not an error.

A fully-commented template is shipped alongside the tool as
`poe-eval-tool.cfg.sample`; copy it to `poe-eval-tool.cfg` (next to the
binary, or wherever `$POE_EVAL_TOOL_CONFIG`/`--config` points) and edit it:

```yaml
# Required. Selects the configuration schema; only `1` is accepted.
config-schema-version: 1

# ---- trust: POE-side trust material (no default) ----
trust:
  poe-trust-anchor: /etc/opt/intel/poe-eval-tool/poe-root.pem

# ---- logging: stream-discipline defaults ----
logging:
  verbosity:   warn   # quiet | warn | info | debug; CLI -v / -vv override.
  ansi-colour: auto   # auto | always | never.
```

#### Configuration schema reference

| Section | Key | Type | Required | Default | Allowed values |
|---|---|---|:---:|---|---|
| (top-level) | `config-schema-version` | int | yes | — | `1` |
| `trust` | `poe-trust-anchor` | string | no | none | PEM file, CAdir path, or SHA-256 fingerprint — same as `--poe-trust-anchor` |
| `logging` | `verbosity` | string | no | `warn` | `quiet` \| `warn` \| `info` \| `debug` |
| `logging` | `ansi-colour` | string | no | `auto` | `auto` \| `always` \| `never` |

Both `trust` and `logging` sections themselves are optional — omit a whole
section to keep its defaults. Unknown top-level sections or keys anywhere in
the file are rejected; every violation found is reported together in a
single error message (not just the first one).

## Exit codes

`id-owner` and `print` return one of the following exit codes:

| Code | Meaning                                                            |
|:----:|-----------------------------------------------------------------------|
|  0   | Success                                                              |
|  1   | Operational failure (e.g. failed to write an output file)           |
|  2   | Input failure (bad CLI usage, unreadable/malformed input, invalid config) |
|  3   | Policy failure (signature/chain/PIID/validity check failed)         |
|  4   | Internal failure (unexpected error)                                 |

For `id-owner`, the specific failure is additionally reported as an
`errorCode` / `errorClass` / `message` triple (`--json`) or equivalent
human-readable fields, letting a caller distinguish, for example, a
signature failure from a PIID mismatch without parsing free-text messages.

## License

This project is licensed under the BSD 3-Clause license. See
[License.txt](../License.txt) for details.
