# Intel® Platform Ownership Endorsement Generator (Intel® POE Generator)

A major step in Intel's [Platform Ownership Endorsement](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/platform-ownership-endorsements.html) flow is to extract platform identities and to generate signed POE structures.

For now, this tool is able to extract Platform Instance IDs (PIID) and Processor Registration IDs (PRID) from Platform Manifests, PCK Certificates, or SGX/TD Quotes.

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
  extract     Extract PIID/PRID from pm, pck_cert, or quote
  generate    Generate the unsigned PoE context envelope (poe.ctx.cbor)
  derive-tbs  Derive COSE Sig_Structure (to-be-signed) bytes from poe.ctx.cbor
  cat-sig     Assemble the final signed CoRIM from poe.ctx.cbor + external
              raw ECDSA P-384 signature
  sign        Sign poe.ctx.cbor in-process with a local PEM key (ES384)
  print       Pretty-print any tool artefact (JSON or CBOR) for inspection
  version     Show tool version

Global options:
  --verbose can be placed before or after <command>

Examples:
  poe-gen-tool extract    --help
  poe-gen-tool extract    --type pm        platform_manifest.bin
  poe-gen-tool extract    --type pck_cert  pck_cert.pem
  poe-gen-tool extract    --type quote     quote.dat
  poe-gen-tool generate   --signer-name "Intel Corp" --owner "ACME" \
                          --kid 000102...2e2f --out poe.ctx.cbor platform_identifiers.json
  poe-gen-tool derive-tbs --out poe.tbs.bin poe.ctx.cbor
  poe-gen-tool cat-sig    --sig poe.sig.bin --out poe.signed.corim poe.ctx.cbor
  poe-gen-tool sign       --signature-provider key:signer.key --out poe.signed.corim poe.ctx.cbor
  poe-gen-tool print      poe.signed.corim
  poe-gen-tool version
```


### `extract` Command

```
Usage:
  poe-gen-tool extract --type <pm|pck_cert|quote> <input_file>

  -h, --help      Show this help message
  -t, --type arg  Type of the input_file (required). One of:
                    pm       : for platform manifest (Base16 format)
                    pck_cert : for PCK certificate (PEM format)
                    quote    : for quote

Examples:
  poe-gen-tool extract --type pm platform_manifest.bin
  poe-gen-tool extract --type pm platform_manifest.bin --verbose
  poe-gen-tool extract --type pck_cert pck_cert.pem
  poe-gen-tool extract --type quote quote.dat

Global options:
  --verbose, -v   Show what is being done (can be placed before or after 'extract')

Notes:
  At the same time, you can only provide one and only one type for these three types: pm, pck_cert, quote.
```


### `generate` Command

```
Usage:
  poe-gen-tool generate [options] <platform_identifiers.json>

Options:
  -h, --help                  Show this help message
  -o, --out FILE              Output path (default: poe.ctx.cbor)
  -c, --config FILE           YAML configuration file (CLI flags override values from this file)
      --signer-name NAME      COSE signer-name (required unless --cert provides a CN)
      --owner OWNER           CoRIM owner string (required)
      --kid HEX               COSE key-id, hex-encoded SHA-384 of the signing
                              public key (96 hex chars = 48 bytes).
                              Required unless --pubkey, --cert, or --cert-chain
                              is supplied (in which case it is auto-derived).
      --pubkey FILE           PEM SubjectPublicKeyInfo. Auto-derives --kid as
                              SHA-384(SPKI) per RFC 9360. Mutually exclusive
                              with --cert.
      --cert FILE             PEM X.509 certificate. Auto-derives --kid as
                              SHA-384(SPKI), and uses the subject CN as a
                              fallback for --signer-name when --signer-name
                              is not given. Mutually exclusive with --pubkey.
      --cert-chain FILE       PEM bundle of X.509 certificates, leaf first,
                              root last. Embedded into the ctx envelope under
                              internal key 2 (mapped to COSE x5chain / RFC 9360
                              header label 33 by the downstream assembler).
                              Leaf must be EC P-384 (ES384). When --pubkey or
                              --cert is also supplied, the leaf must match the
                              signing key.
      --issue-date DATE       Issue date in YYYY-MM-DD format (default: today, UTC)
      --expiration-date DATE  Expiration date in YYYY-MM-DD format (default: issue-date + 1 year)
      --url URL               Distribution URL (optional; omitted from the
                              COSE protected header when not set)

Input:
  <platform_identifiers.json>  JSON object produced by `poe-gen-tool extract`,
                               must contain at least the `platformInstanceId` field.

Examples:
  poe-gen-tool generate --signer-name "Intel Corp" --owner "ACME" \
                        --kid 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f \
                        --out poe.ctx.cbor platform_identifiers.json

  poe-gen-tool generate --config gen.yml platform_identifiers.json

  # CLI overrides config:
  poe-gen-tool generate --config gen.yml --owner "Override Owner" platform_identifiers.json
```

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
(or the development helper `scripts/assemble_corim.py`) consumes this
envelope to derive the COSE `Sig_structure` bytes that an external signer
must sign. The `cat-sig` sub-command then folds the resulting raw
signature back into a final `COSE_Sign1`-tagged CoRIM.

#### Configuration File Format

When `--config FILE` is supplied, the tool reads a YAML file with the
following keys (all optional; any field can be overridden on the CLI):

```yaml
signer_name:      "Intel Corp"
owner:            "ACME Owner"
kid:              "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"  # 96 hex chars (SHA-384 of the signing key)
validity_days:    365                                # optional, in (0, 36500]; default 365
distribution_url: "https://example.com/corim"        # optional; omitted from the COSE protected header when unset

# Optional signer-identity sources (mirror --pubkey / --cert / --cert-chain).
# pubkey_file and cert_file are mutually exclusive.
pubkey_file:      "/etc/poe/signer-pub.pem"          # auto-derives kid
cert_file:        "/etc/poe/signer.pem"              # auto-derives kid; CN fallback for signer_name
cert_chain_file:  "/etc/poe/signer-chain.pem"        # leaf -> root; embedded as COSE x5chain
```

When any of `pubkey_file`, `cert_file`, or `cert_chain_file` is set (or the
matching CLI flag is used), `kid` is auto-derived as `SHA-384(SubjectPublicKeyInfo)`
from the supplied key/cert/leaf and need not be set explicitly. If `kid` is
also supplied, it must match the derived value or `generate` exits with code 1.

Required fields (`signer_name`, `owner`, `kid`) must be supplied either via
the config file or via the CLI flags; otherwise the command exits with an
error. The `--issue-date` and `--expiration-date` flags are CLI-only and are
not read from the config file.

A fully-commented template is shipped alongside the tool at
[`poe-gen-tool.yml.sample`](poe-gen-tool.yml.sample). Copy it to
`poe-gen-tool.yml` (the default path the tool looks for in the current
directory when `--config` is not given) and edit the values:

```bash
cp poe-gen-tool/poe-gen-tool.yml.sample ./poe-gen-tool.yml
$EDITOR ./poe-gen-tool.yml
```

Note: the repository intentionally does **not** ship a ready-to-load
`poe-gen-tool.yml` — only the `.sample`. This avoids accidentally signing a
production CoRIM with placeholder credentials when the tool is run from the
source tree.

#### Exit codes

| Code | Meaning                                                      |
|:----:|--------------------------------------------------------------|
|  0   | Success                                                      |
|  1   | Runtime error (I/O, JSON/YAML parse, CBOR build, validation) |
|  2   | CLI usage error (missing/unknown option, wrong argument)     |


### `derive-tbs` Command

```
Usage:
  poe-gen-tool derive-tbs [--out <file>] <poe.ctx.cbor>

Options:
  -h, --help        Show this help message
  -o, --out FILE    Output path for the TBS bytes (default: <input_file>.tbs)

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
poe-gen-tool derive-tbs poe.ctx.cbor                       # → poe.ctx.cbor.tbs
openssl dgst -sha384 -sign signer_key.pem \
             -out signature.der poe.ctx.cbor.tbs           # DER signature
```

Existing destination files are overwritten silently.

#### Exit codes

| Code | Meaning                                                      |
|:----:|--------------------------------------------------------------|
|  0   | Success                                                      |
|  1   | Runtime error (I/O, invalid CBOR, missing/malformed fields)  |
|  2   | CLI usage error (missing/unknown option, wrong argument)     |


### `cat-sig` Command

```
Usage:
  poe-gen-tool cat-sig --sig <file> [--out <file>] <poe.ctx.cbor>

Options:
  -h, --help        Show this help message
  -s, --sig FILE    ECDSA P-384 signature produced by the external signer
                    over the `derive-tbs` output. Accepts either a raw
                    96-byte `r || s` or an ASN.1 DER `Ecdsa-Sig-Value`
                    (RFC 3279) — auto-detected by size.
  -o, --out FILE    Output path for the signed CoRIM
                    (default: <input_file>.signed.corim)

Input:
  <poe.ctx.cbor>    Context envelope produced by `generate`. MUST embed an
                    x5chain (use `generate --cert-chain ...`); cat-sig will
                    refuse to run on a chain-less envelope.

Examples:
  poe-gen-tool cat-sig --sig poe.sig.bin poe.ctx.cbor
  poe-gen-tool cat-sig --sig poe.sig.bin --out poe.signed.corim poe.ctx.cbor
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
If verification fails the command exits with code 1 and **no output file
is created** — this protects you from shipping a CoRIM the verifier would
reject.

End-to-end signing flow:

```bash
poe-gen-tool derive-tbs poe.ctx.cbor                        # → poe.ctx.cbor.tbs
openssl dgst -sha384 -sign signer_key.pem \
             -out poe.sig.bin poe.ctx.cbor.tbs              # DER signature
poe-gen-tool cat-sig --sig poe.sig.bin --out poe.signed.corim poe.ctx.cbor
```

Existing destination files are overwritten silently.

#### Exit codes

| Code | Meaning                                                          |
|:----:|------------------------------------------------------------------|
|  0   | Success (signature verified, signed CoRIM written)               |
|  1   | Runtime error (I/O, invalid CBOR, missing x5chain, sig wrong     |
|      | length, signature does NOT verify against leaf cert)             |
|  2   | CLI usage error (missing/unknown option, wrong argument)         |


### `sign` Command

```
Usage:
  poe-gen-tool sign --signature-provider key:<pem> [--out <file>] <poe.ctx.cbor>

Options:
  -h, --help                     Show this help message
  -s, --signature-provider SPEC  Signing key as 'key:<pem>' (unencrypted EC
                                 P-384). The key file MUST NOT be readable by
                                 group or other (chmod 600).
  -o, --out FILE                 Output path for the signed CoRIM
                                 (default: <input_file>.signed.corim)

Input:
  <poe.ctx.cbor>    Context envelope produced by `generate`. MUST embed an
                    x5chain (use `generate --cert-chain ...`); sign will
                    refuse to run on a chain-less envelope.

Examples:
  poe-gen-tool sign --signature-provider key:signer.key poe.ctx.cbor
  poe-gen-tool sign --signature-provider key:signer.key --out poe.signed.corim poe.ctx.cbor
```

`sign` is the in-process counterpart of the `derive-tbs` + `cat-sig` pair:
it reads the unsigned `poe.ctx.cbor`, signs it locally with `ES384`
(`ECDSA P-384 / SHA-384`) using the supplied PEM key, and writes the same
wire-format untagged `COSE_Sign1` CoRIM that `cat-sig` would produce.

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
|  1   | Runtime error (I/O, invalid CBOR, missing x5chain, key not on    |
|      | P-384, key does not match leaf cert, encrypted PEM)              |
|  2   | CLI usage error (missing/unknown option, wrong argument)         |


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


The output includes a `syntaxVersion` field (currently `1`) that identifies the format version.
Consumers should check this value before parsing to ensure compatibility with the expected format.

A formal JSON Schema is provided at [`schemas/extract-output.schema.json`](schemas/extract-output.schema.json).
You can use it to validate output programmatically, for example with any JSON Schema 2020-12 compliant validator.

### Parsing guidance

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

  | Field               | `--type pm` | `--type pck_cert` | `--type quote` |
  |---------------------|:-----------:|:-----------------:|:--------------:|
  | `syntaxVersion`     | present     | present           | present        |
  | `platformInstanceId`| present     | present           | present        |
  | `deviceIds`         | present     | absent            | absent         |

### Example outputs

Result for extraction from PCK Certificate or SGX/TD Quote:

```json
{
  "syntaxVersion": 1,
  "platformInstanceId": "0a0b0c0d0e0f101112131415161718ff"
}
```

Result for extraction from Platform Manifest:

```json
{
  "syntaxVersion": 1,
  "platformInstanceId": "0a0b0c0d0e0f101112131415161718ff",
  "deviceIds": [
    "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "b2c3d4e5f6071829304a5b6c7d8e9fa0"
  ]
}
```
