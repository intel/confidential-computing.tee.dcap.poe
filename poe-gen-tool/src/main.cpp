/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * File: main.cpp
 * generate the raw data for PIID/PRID retrieval
 */

#include <cxxopts.hpp>
#include <iostream>
#include <set>
#include <string>
#include <variant>
#include <vector>

#include "cli_types.h"
#include "commands/cat_sig.h"
#include "commands/sign.h"
#include "commands/derive_tbs.h"
#include "commands/generate.h"
#include "commands/genkey.h"
#include "commands/prepare.h"
#include "commands/print.h"
#include "commands/issue.h"
#include "commands/verify_devid.h"
#include "exit_codes.h"
#include "constants.h"
#include "utility.h"

using namespace intel::dcap::poe::gen;

constexpr std::string_view VER_PRODUCTNAME_STR = "poe-gen-tool";

constexpr std::string_view STRPRODUCTVER = constants::kToolVersion;

namespace {
cxxopts::Options create_root_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help("[--verbose] <command> [<args>]");
    options.add_options()
        ("v,verbose", "Show what is being done")
        ("h,help", "Show command help")
        ("command", "Subcommand to run: extract | generate | derive-tbs | cat-sig | sign | genkey | prepare | print | issue | verify-devid | version",
         cxxopts::value<Command>());

    options.parse_positional({"command"});
    options.positional_help("");  // suppress "positional parameters" suffix in help
    options.allow_unrecognised_options();  // command-specific options will go here
    return options;
}

// Subparser for the "generate" command.
cxxopts::Options create_generate_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help(
        "generate [--config <file>] [-S|--signer-name <n>] [-O|--owner-name <o>]\n"
        "         [--kid <hex>] [-x|--x5chain <pem-bundle> | -K|--pubkey <pem>]\n"
        "         [--no-check-kid] [--strip-root] [--not-before <ts>]\n"
        "         [--not-after <ts> | --lifetime-days <n>]\n"
        "         [--refresh-uri <uri>] [--allow-validity-exceeds-chain=<bool>]\n"
        "         [-o|--out <file>] <platform_identifiers.json>");
    options.add_options()
        ("h,help",           "Show this help message")
        ("c,config",         "Config file (default: $POE_GEN_TOOL_CONFIG, then the"
                             " packaged location, then next to the executable)",
         cxxopts::value<std::string>())
        ("S,signer-name",    "CoRIM signer name (overrides config; falls back to x5chain leaf CN)",
         cxxopts::value<std::string>())
        ("O,owner-name",     "Platform owner name (overrides config; falls back to signer-name)",
         cxxopts::value<std::string>())
        ("kid",              "COSE Key Thumbprint (SHA-384) hex (96 chars); overrides config / auto-derivation",
         cxxopts::value<std::string>())
        ("x,x5chain",        "PEM bundle (leaf first, root last); embedded as COSE x5chain (header 33)",
         cxxopts::value<std::string>())
        ("K,pubkey",         "PEM signer public key; auto-derives --kid (XOR --x5chain)",
         cxxopts::value<std::string>())
        ("no-check-kid",     "Skip cross-checking a supplied --kid against the signing key",
         cxxopts::value<bool>()->default_value("false"))
        ("strip-root",       "Drop trailing self-signed root cert from the embedded x5chain",
         cxxopts::value<bool>()->default_value("false"))
        ("not-before",       "Endorsement start (RFC 3339, e.g. 2026-01-01T00:00:00Z; default: invocation wall-clock)",
         cxxopts::value<std::string>())
        ("not-after",        "Endorsement end (RFC 3339, e.g. 2027-01-01T00:00:00Z; XOR --lifetime-days)",
         cxxopts::value<std::string>())
        ("lifetime-days",    "Endorsement lifetime in days from not-before (XOR --not-after)",
         cxxopts::value<int>())
        ("refresh-uri",      "Absolute URI for the protected header; may embed {PIID} token",
         cxxopts::value<std::string>())
        ("allow-validity-exceeds-chain",
         "When false, refuse to issue if rim-validity extends past the chain"
         " (default: true → emit one-shot WARN instead)",
         cxxopts::value<bool>()->default_value("true"))
        ("o,out",            "Write tagged ctx envelope #6.1347372387(...) to <file>"
                             " (default: <input_basename>.ctx.cbor)",
         cxxopts::value<std::string>())
        ("input_file",       "platform_identifiers.json from extract",
         cxxopts::value<std::string>());

    options.parse_positional({"input_file"});
    options.positional_help("");
    return options;
}

void show_generate_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " generate platform_identifiers.json\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " generate -S \"Intel Corp\" -O \"My Org\" --kid <96-hex>"
                 " platform_identifiers.json\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " generate -x signer-chain.pem --lifetime-days 365"
                 " platform_identifiers.json\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " generate -x chain.pem --refresh-uri 'https://corim.example.com/{PIID}'"
                 " platform_identifiers.json\n\n";
    std::cout << "Config file:\n"
              << "  A single YAML mapping carrying 'config-schema-version: 1'.\n"
              << "  It is located via $POE_GEN_TOOL_CONFIG, then the packaged\n"
              << "  location, or passed with --config FILE. Example:\n"
              << "    config-schema-version: 1\n"
              << "    signer:\n"
              << "      name: \"Intel Corporation\"\n"
              << "      kid:  \"<96 hex chars: SHA-384 of the signing public key>\"\n"
              << "    endorsement:\n"
              << "      owner-name:    \"Platform Owner\"\n"
              << "      lifetime-days: 1825   # optional, default 1825\n"
              << "  A fully-commented template is shipped at\n"
              << "  poe-gen-tool/poe-gen-tool.cfg.sample — copy it and edit.\n\n";
}

// Subparser for the "extract" command (delta on top of global params).
// Once usage grows more complex, a full subcommand-like parser can be used.
cxxopts::Options create_extract_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help("extract [--type <pm|pck_cert|quote>] [--out <file>] [--deviceids] <input_file>");
    options.add_options()
        ("h,help", "Show this help message")
        ("t,type",
         "Type of the input_file (autodetected when omitted). One of:\n"
         "  pm       : for platform manifest (Base16 format)\n"
         "  pck_cert : for PCK certificate (PEM format)\n"
         "  quote    : for quote",
         cxxopts::value<InputType>())
        ("o,out", "Write JSON output to <file> instead of stdout",
         cxxopts::value<std::string>())
        ("d,deviceids",
         "Include the deviceIds (PRIDs) array in the output (pm type only). "
         "Default omits PRIDs from the JSON.")
        ("input_file", "Input file path", cxxopts::value<std::string>());

    options.parse_positional({"input_file"});
    options.positional_help("");  // suppress "positional parameters" suffix in help
    return options;
}

// Subparser for the "derive-tbs" command.
cxxopts::Options create_derive_tbs_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help("derive-tbs [--out <file>] <poe.ctx.cbor>");
    options.add_options()
        ("h,help",     "Show this help message")
        ("o,out",      "Write TBS bytes to <file> (default: <input>.tbs.cbor)",
         cxxopts::value<std::string>())
        ("input_file", "ctx envelope produced by 'generate'",
         cxxopts::value<std::string>());

    options.parse_positional({"input_file"});
    options.positional_help("");
    return options;
}

void show_derive_tbs_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " derive-tbs poe.ctx.cbor\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " derive-tbs --out poe.tbs.cbor poe.ctx.cbor\n\n";
    std::cout << "Notes:\n"
              << "  Emits the COSE Sig_Structure bytes (RFC 9052 §4.4):\n"
              << "    [\"Signature1\", protected_bstr, h'', payload_bstr]\n"
              << "  An external signer applies ECDSA P-384 / SHA-384 and\n"
              << "  produces a 96-byte raw r||s signature for 'cat-sig'.\n"
              << "  Existing output files are overwritten silently.\n";
}

// Subparser for the "cat-sig" command.
cxxopts::Options create_cat_sig_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help("cat-sig --sig <file> [-x|--x5chain <pem>] [--out <file>] <poe.ctx.cbor>");
    options.add_options()
        ("h,help",     "Show this help message")
        ("s,sig",      "Raw 96-byte ECDSA P-384 signature (r||s) from the external signer",
         cxxopts::value<std::string>())
        ("x,x5chain",  "Signer cert chain PEM (leaf first); required for a deferred ctx, "
                       "else overrides the embedded chain (leaf key must match)",
         cxxopts::value<std::string>())
        ("o,out",      "Write signed CoRIM to <file> (default: <input>.signed.corim.cbor)",
         cxxopts::value<std::string>())
        ("input_file", "ctx envelope produced by 'generate'",
         cxxopts::value<std::string>());

    options.parse_positional({"input_file"});
    options.positional_help("");
    return options;
}

void show_cat_sig_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " cat-sig --sig poe.sig.bin poe.ctx.cbor\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " cat-sig --sig poe.sig.bin --out poe.signed.corim poe.ctx.cbor\n\n";
    std::cout << "Notes:\n"
              << "  Assembles the final untagged COSE_Sign1 (RFC 9052):\n"
              << "    [protected_bstr, {33: x5chain}, payload_bstr, raw_sig]\n"
              << "  The signer cert chain comes from the ctx envelope when\n"
              << "  'generate --x5chain' embedded one. If the ctx was built with\n"
              << "  'generate --pubkey' (x5chain deferred), pass the chain now\n"
              << "  with --x5chain; supplying --x5chain over an embedded chain\n"
              << "  overrides it (the leaf public key must match). The signature\n"
              << "  is verified against the leaf cert (x5chain[0]) BEFORE the\n"
              << "  output is written; a verification failure aborts with exit "
              << ExitCode::Policy << ".\n"
              << "  Existing output files are overwritten silently.\n";
}

// Subparser for the "sign" command.
cxxopts::Options create_sign_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help("sign --signature-provider key:<pem> [-x|--x5chain <pem>] [--out <file>] <poe.ctx.cbor>");
    options.add_options()
        ("h,help",     "Show this help message")
        ("s,signature-provider", "Signing key, given as 'key:<pem>' (unencrypted EC P-384)",
         cxxopts::value<std::string>())
        ("x,x5chain",  "Signer cert chain PEM (leaf first); required for a deferred ctx, "
                       "else overrides the embedded chain (leaf key must match)",
         cxxopts::value<std::string>())
        ("o,out",      "Write signed CoRIM to <file> (default: <input>.signed.corim.cbor)",
         cxxopts::value<std::string>())
        ("input_file", "ctx envelope produced by 'generate'",
         cxxopts::value<std::string>());

    options.parse_positional({"input_file"});
    options.positional_help("");
    return options;
}

void show_sign_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " sign --signature-provider key:signer.key poe.ctx.cbor\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " sign --signature-provider key:signer.key --out poe.signed.corim poe.ctx.cbor\n\n";
    std::cout << "Notes:\n"
              << "  Signs the ctx envelope in-process with ECDSA P-384 / SHA-384 and writes\n"
              << "  the final untagged COSE_Sign1 CoRIM. The 'key:' provider takes a\n"
              << "  PEM EC P-384 private key; the 'script:' provider is not yet\n"
              << "  supported. The signer cert chain comes from the ctx envelope,\n"
              << "  or from --x5chain when the ctx is deferred ('generate\n"
              << "  --pubkey'); --x5chain over an embedded chain overrides it. The\n"
              << "  key MUST match the public key in x5chain[0]; a mismatch aborts\n"
              << "  before any output is written. Encrypted PEM keys are refused;\n"
              << "  decrypt first or use the external-signer flow (derive-tbs +\n"
              << "  cat-sig).\n"
              << "  Existing output files are overwritten silently.\n";
}

// Subparser for the "print" command.
cxxopts::Options create_print_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help("print [--type <identifiers|ctx|tbs|signed-corim|pcm>] [--json] <input_file>");
    options.add_options()
        ("h,help", "Show this help message")
        ("t,type",
         "Artefact family of <input_file> (autodetected when omitted). One of:\n"
         "  identifiers  : platform_identifiers.json (from extract)\n"
         "  ctx          : poe.ctx.cbor (unsigned ctx envelope)\n"
         "  tbs          : poe.tbs.cbor (COSE Sig_Structure)\n"
         "  signed-corim : poe.signed.corim (COSE_Sign1)\n"
         "  pcm          : Platform Composition Manifest JSON",
         cxxopts::value<PrintArtifactType>())
        ("j,json", "Emit a machine-readable JSON object instead of pretty-printed text")
        ("input_file", "Artefact to print (JSON or CBOR)",
         cxxopts::value<std::string>());

    options.parse_positional({"input_file"});
    options.positional_help("");
    return options;
}

void show_print_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " print platform_identifiers.json\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " print poe.ctx.cbor\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " print --type signed-corim poe.signed.corim\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " print --json poe.signed.corim\n\n";
    std::cout << "Notes:\n"
              << "  Performs a structural sanity-check only: it surfaces the\n"
              << "  structural and identity fields of the artefact (and, for signed\n"
              << "  CoRIMs, the alg, kid, x5chain subjects, signer-name and\n"
              << "  rim-validity) but does NOT perform trust-anchor or PKIX path\n"
              << "  validation. When --type is supplied the input is parsed strictly\n"
              << "  against that family with no autodetect fallback.\n";
}

// Stock help with extra examples
void show_root_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Commands:\n";
    std::cout << "  extract     Extract PIID/PRID from pm, pck_cert, or quote\n";
    std::cout << "  generate    Build unsigned CoRIM (poe.ctx.cbor) from platform identifiers\n";
    std::cout << "  derive-tbs  Derive COSE Sig_Structure bytes from poe.ctx.cbor for external signing\n";
    std::cout << "  cat-sig     Assemble final signed CoRIM from poe.ctx.cbor + external raw signature\n";
    std::cout << "  sign        Sign poe.ctx.cbor in-process with a local PEM key\n"
              << "              (ECDSA P-384 / SHA-384)\n";
    std::cout << "  genkey      Generate a debug ES384 chain (root + leaf) for local testing\n";
    std::cout << "  prepare     Run extract -> generate -> derive-tbs in one step (external-signing flow)\n";
    std::cout << "  print       Pretty-print any tool artefact (JSON or CBOR) for inspection\n";
    std::cout << "  issue       Run extract -> generate -> sign in one step (local in-process signing)\n";
    std::cout << "  verify-devid Verify device IDs from identifiers or a PCM\n";
    std::cout << "  version     Show tool version\n\n";
    std::cout << "Global options:\n";
    std::cout << "  --verbose can be placed before or after <command>\n\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --help\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type pm        platform_manifest.bin\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type pck_cert  pck_cert.pem\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type quote     quote.dat\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " version\n\n";
}

// Subparser for the "genkey" command.
cxxopts::Options create_genkey_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help(
        "genkey [--subject <cn>] [--days <n>] [--out-key <file>] [--out-chain <file>]");
    options.add_options()
        ("h,help",      "Show this help message")
        ("subject",     "Leaf CN body; the tool prepends \"[DEBUG] \" (default: POE Test Signer)",
         cxxopts::value<std::string>())
        ("days",        "Validity in days for both root and leaf (default: 365, must be > 0)",
         cxxopts::value<int>())
        ("out-key",     "Write leaf private key to <file> (default: signer.key)",
         cxxopts::value<std::string>())
        ("out-chain",   "Write leaf+root PEM bundle to <file> (default: signer.chain.pem)",
         cxxopts::value<std::string>());

    options.positional_help("");
    return options;
}

void show_genkey_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " genkey\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " genkey --subject \"My Lab Signer\" --days 30\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " genkey --out-key lab.key --out-chain lab.chain.pem\n\n";
    std::cout << "Notes:\n"
              << "  Generates a 2-element ES384 (ECDSA P-384) chain for LOCAL DEBUG\n"
              << "  use only. Both subjects carry a \"[DEBUG] \" prefix; the root CN\n"
              << "  is fixed to \"[DEBUG] POE Test Root\". The root private key is\n"
              << "  wiped and never persisted; only the leaf private key is written.\n"
              << "  The output chain is leaf-first followed by the self-signed root,\n"
              << "  ready for `generate --x5chain`. Existing output files are\n"
              << "  overwritten silently; the leaf key file is always set to mode 0600.\n";
}

// Subparser for the "prepare" meta-command (extract -> generate -> derive-tbs).
cxxopts::Options create_prepare_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help(
        "prepare [--type <pm|pck_cert|quote>] [--deviceids]\n"
        "        [--config <file>] [-S|--signer-name <n>] [-O|--owner-name <o>]\n"
        "        [--kid <hex>] [-x|--x5chain <pem-bundle> | -K|--pubkey <pem>]\n"
        "        [--no-check-kid] [--strip-root] [--not-before <ts>]\n"
        "        [--not-after <ts> | --lifetime-days <n>]\n"
        "        [--refresh-uri <uri>] [--allow-validity-exceeds-chain=<bool>]\n"
        "        [--trusted-devid-provider <spec>]\n"
        "        [--trusted-devid-provider-timeout=<seconds>]\n"
        "        [--out-ctx <file>] [--out-tbs <file>] <input_file>");
    options.add_options()
        ("h,help",           "Show this help message")
        ("t,type",
         "Type of the input_file (autodetected when omitted): pm | pck_cert | quote",
         cxxopts::value<InputType>())
        ("d,deviceids",
         "Include the deviceIds (PRIDs) array (pm type only)")
        ("c,config",         "Config file (default: poe-gen-tool.cfg)",
         cxxopts::value<std::string>())
        ("S,signer-name",    "CoRIM signer name (overrides config; falls back to x5chain leaf CN)",
         cxxopts::value<std::string>())
        ("O,owner-name",     "Platform owner name (overrides config; falls back to signer-name)",
         cxxopts::value<std::string>())
        ("kid",              "COSE Key Thumbprint (SHA-384) hex (96 chars); overrides config / auto-derivation",
         cxxopts::value<std::string>())
        ("x,x5chain",        "PEM bundle (leaf first, root last); embedded as COSE x5chain (header 33)",
         cxxopts::value<std::string>())
        ("K,pubkey",         "PEM signer public key; auto-derives --kid (XOR --x5chain)",
         cxxopts::value<std::string>())
        ("no-check-kid",     "Skip cross-checking a supplied --kid against the signing key",
         cxxopts::value<bool>()->default_value("false"))
        ("strip-root",       "Drop trailing self-signed root cert from the embedded x5chain",
         cxxopts::value<bool>()->default_value("false"))
        ("not-before",       "Endorsement start (RFC 3339, e.g. 2026-01-01T00:00:00Z; default: invocation wall-clock)",
         cxxopts::value<std::string>())
        ("not-after",        "Endorsement end (RFC 3339, e.g. 2027-01-01T00:00:00Z; XOR --lifetime-days)",
         cxxopts::value<std::string>())
        ("lifetime-days",    "Endorsement lifetime in days from not-before (XOR --not-after)",
         cxxopts::value<int>())
        ("refresh-uri",      "Absolute URI for the protected header; may embed {PIID} token",
         cxxopts::value<std::string>())
        ("allow-validity-exceeds-chain",
         "When false, refuse to issue if rim-validity extends past the chain"
         " (default: true -> emit one-shot WARN instead)",
         cxxopts::value<bool>()->default_value("true"))
        ("trusted-devid-provider", "Trusted device-ID provider specification",
         cxxopts::value<std::string>())
        ("trusted-devid-provider-timeout", "Trusted device-ID provider timeout in seconds",
         cxxopts::value<int>())
        ("out-ctx",          "Write the unsigned ctx envelope to <file> (default: poe.ctx.cbor)",
         cxxopts::value<std::string>())
        ("out-tbs",          "Write the COSE Sig_Structure to <file> (default: poe.tbs.cbor)",
         cxxopts::value<std::string>())
        ("input_file",       "Platform Manifest / PCK cert / Quote",
         cxxopts::value<std::string>());

    options.parse_positional({"input_file"});
    options.positional_help("");
    return options;
}

// Subparser for the "issue" meta-command (extract -> generate -> sign).
cxxopts::Options create_issue_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help(
        "issue [--type <pm|pck_cert|quote>] [--deviceids]\n"
        "      [--config <file>] [-S|--signer-name <n>] [-O|--owner-name <o>]\n"
        "      [--kid <hex>] [-x|--x5chain <pem-bundle> | -K|--pubkey <pem>]\n"
        "      [--no-check-kid] [--strip-root] [--not-before <ts>]\n"
        "      [--not-after <ts> | --lifetime-days <n>]\n"
        "      [--refresh-uri <uri>] [--allow-validity-exceeds-chain=<bool>]\n"
        "      --signature-provider key:<pem> [-o|--out <file>] <input_file>");
    options.add_options()
        ("h,help",           "Show this help message")
        ("t,type",
         "Type of the input_file (autodetected when omitted): pm | pck_cert | quote",
         cxxopts::value<InputType>())
        ("d,deviceids",
         "Include the deviceIds (PRIDs) array (pm type only)")
        ("c,config",         "Config file (default: poe-gen-tool.cfg)",
         cxxopts::value<std::string>())
        ("S,signer-name",    "CoRIM signer name (overrides config; falls back to x5chain leaf CN)",
         cxxopts::value<std::string>())
        ("O,owner-name",     "Platform owner name (overrides config; falls back to signer-name)",
         cxxopts::value<std::string>())
        ("kid",              "COSE Key Thumbprint (SHA-384) hex (96 chars); overrides config / auto-derivation",
         cxxopts::value<std::string>())
        ("x,x5chain",        "PEM bundle (leaf first, root last); embedded as COSE x5chain (header 33)",
         cxxopts::value<std::string>())
        ("K,pubkey",         "PEM signer public key; auto-derives --kid (XOR --x5chain)",
         cxxopts::value<std::string>())
        ("no-check-kid",     "Skip cross-checking a supplied --kid against the signing key",
         cxxopts::value<bool>()->default_value("false"))
        ("strip-root",       "Drop trailing self-signed root cert from the embedded x5chain",
         cxxopts::value<bool>()->default_value("false"))
        ("not-before",       "Endorsement start (RFC 3339, e.g. 2026-01-01T00:00:00Z; default: invocation wall-clock)",
         cxxopts::value<std::string>())
        ("not-after",        "Endorsement end (RFC 3339, e.g. 2027-01-01T00:00:00Z; XOR --lifetime-days)",
         cxxopts::value<std::string>())
        ("lifetime-days",    "Endorsement lifetime in days from not-before (XOR --not-after)",
         cxxopts::value<int>())
        ("refresh-uri",      "Absolute URI for the protected header; may embed {PIID} token",
         cxxopts::value<std::string>())
        ("allow-validity-exceeds-chain",
         "When false, refuse to issue if rim-validity extends past the chain"
         " (default: true -> emit one-shot WARN instead)",
         cxxopts::value<bool>()->default_value("true"))
        ("s,signature-provider", "Signing key, given as 'key:<pem>' (unencrypted EC P-384)",
         cxxopts::value<std::string>())
        ("o,out",            "Write signed CoRIM to <file> (default: poe.signed.corim.cbor)",
         cxxopts::value<std::string>())
        ("input_file",       "Platform Manifest / PCK cert / Quote",
         cxxopts::value<std::string>());

    options.parse_positional({"input_file"});
    options.positional_help("");
    return options;
}

// Subparser for the "verify-devid" command.
cxxopts::Options create_verify_devid_options() {
    cxxopts::Options options(std::string(VER_PRODUCTNAME_STR),
                             "Intel(R) Platform Ownership Endorsement Generator");

    options.custom_help(
        "verify-devid [-t|--type <identifiers|pcm>] [--config <file>]\n"
        "             [--trusted-devid-provider <spec>]\n"
        "             [--trusted-devid-provider-timeout=<seconds>]\n"
        "             [--pcm-trust-anchor <file>] [-o|--out <file>] <input_file>");
    options.add_options()
        ("h,help", "Show this help message")
        ("t,type",
         "Type of the input file (autodetected when omitted). One of: identifiers | pcm",
         cxxopts::value<VerifyDevidInputType>())
        ("config", "Configuration file", cxxopts::value<std::string>())
        ("trusted-devid-provider", "Trusted device-ID provider specification",
         cxxopts::value<std::string>())
        ("trusted-devid-provider-timeout", "Trusted device-ID provider timeout in seconds",
         cxxopts::value<int>())
        ("pcm-trust-anchor", "PCM trust-anchor file", cxxopts::value<std::string>())
        ("o,out", "Write verification output to <file>", cxxopts::value<std::string>());

    // Collect the path from unmatched arguments so the parser's internal
    // positional key cannot also become an undocumented named option.
    options.positional_help("");
    options.allow_unrecognised_options();
    return options;
}

void show_verify_devid_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
}

void show_prepare_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " prepare platform_manifest.bin\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " prepare -x signer-chain.pem --lifetime-days 365"
                 " platform_manifest.bin\n\n";
    std::cout << "Notes:\n"
              << "  Convenience orchestration of the default external-signing\n"
              << "  flow: extract -> generate -> derive-tbs. Produces the unsigned\n"
              << "  ctx envelope (--out-ctx) and the COSE Sig_Structure to sign\n"
              << "  externally (--out-tbs). Sign poe.tbs.cbor with your external\n"
              << "  signer, then finish with 'cat-sig'.\n"
              << "  With --deviceids, a resolved trusted device-ID provider gates\n"
              << "  generation after extraction. Without a provider, raw identifiers\n"
              << "  continue; PIID-only extraction keeps the provider dormant.\n"
              << "  Use verify-devid for a published annotated result.\n";
}

void show_issue_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR
              << " issue -x signer-chain.pem --signature-provider key:signer.key"
                 " platform_manifest.bin\n\n";
    std::cout << "Notes:\n"
              << "  Convenience orchestration of the in-process signing flow:\n"
              << "  extract -> generate -> sign. Produces the final signed\n"
              << "  COSE_Sign1 CoRIM (--out, default poe.signed.corim.cbor) in one\n"
              << "  invocation. The 'key:' provider takes a PEM EC P-384 private\n"
              << "  key that MUST match the public key in x5chain[0]. For the\n"
              << "  external-signer flow, use 'prepare' + 'cat-sig' instead.\n";
}

// Extract subcommand help with detailed examples
void show_extract_usage(const cxxopts::Options& options) {
    std::cout << options.help() << "\n";
    std::cout << "Examples:\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type pm platform_manifest.bin\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type pm platform_manifest.bin --out result.json\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type pm platform_manifest.bin --deviceids\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type pm platform_manifest.bin --verbose\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type pck_cert pck_cert.pem\n";
    std::cout << "  " << VER_PRODUCTNAME_STR << " extract --type quote quote.dat\n\n";
    std::cout << "Global options:\n"
              << "  --verbose, -v   Show what is being done (can be placed before or after 'extract')\n\n";
    std::cout << "Notes:\n"
              << "  At the same time, you can only provide one and only one type for these "
                 "three types: pm, pck_cert, quote.\n"
              << "  --type is optional; when omitted, the source kind is autodetected from "
                 "the input file's leading bytes.\n"
              << "  --deviceids applies to pm type only; combining it with pck_cert or quote "
                 "is rejected.\n";
}

[[nodiscard]] bool has_duplicate_option(const cxxopts::ParseResult& result) {
    std::set<std::string> seen;
    for (const auto& arg : result.arguments()) {
        if (!seen.insert(arg.key()).second) {
            std::cerr << "Error: --" << arg.key() << " specified multiple times.\n";
            return true;
        }
    }
    return false;
}

}  // namespace

// Returns ParsedOptions on success, or the typed ExitCode on error/early-exit.
[[nodiscard]] std::variant<ParsedOptions, ExitCode> parse_arg(int argc, const char* argv[]) {
    auto rootOptions = create_root_options();

    if (argc == 1) {
        show_root_usage(rootOptions);
        return ExitCode::Success;
    }

    cxxopts::ParseResult rootResult;
    try {
        // Pass 1: parse only global options + subcommand. Unknown tokens are kept in
        // rootResult.unmatched() for subcommand-specific parsing in pass 2.
        rootResult = rootOptions.parse(argc, argv);
    } catch (const cxxopts::exceptions::exception& e) {
        std::cerr << "Error parsing options: " << e.what() << '\n';
        show_root_usage(rootOptions);
        return ExitCode::Input;
    }

    ParsedOptions opts;
    opts.verbFlag = rootResult.count("verbose") > 0;

    if (rootResult.count("help") && !rootResult.count("command")) {
        show_root_usage(rootOptions);
        return ExitCode::Success;
    }

    if (!rootResult.count("command")) {
        std::cerr << "Error: Missing command. Supported commands: extract, generate, derive-tbs, cat-sig, sign, genkey, prepare, print, issue, verify-devid, version.\n";
        show_root_usage(rootOptions);
        return ExitCode::Input;
    }

    opts.command = rootResult["command"].as<Command>();

    // Subcommand argv shared by all dispatch branches: program name followed by
    // everything the root parser left unmatched (the subcommand tail).
    const auto& unmatched = rootResult.unmatched();
    std::vector<const char*> subArgv;
    subArgv.reserve(unmatched.size() + 1);
    subArgv.push_back(argv[0]);
    for (const auto& arg : unmatched) {
        subArgv.push_back(arg.c_str());
    }

    switch (opts.command) {
        case Command::kVersion:
            if (rootResult.count("help")) {
                show_root_usage(rootOptions);
                return ExitCode::Success;
            }
            if (!rootResult.unmatched().empty()) {
                std::cerr << "Error: 'version' does not take additional arguments.\n";
                show_root_usage(rootOptions);
                return ExitCode::Input;
            }
            return opts;

        case Command::kGenerate: {
            auto generateOptions = create_generate_options();

            if (rootResult.count("help")) {
                show_generate_usage(generateOptions);
                return ExitCode::Success;
            }

            try {
                auto genResult = generateOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                // `--help` after the subcommand ends up in unmatched and is
                // re-parsed here; show help and exit cleanly.
                if (genResult.count("help")) {
                    show_generate_usage(generateOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(genResult)) {
                    show_generate_usage(generateOptions);
                    return ExitCode::Input;
                }

                if (!genResult.count("input_file")) {
                    std::cerr << "Error: Missing input file (platform_identifiers.json)\n";
                    show_generate_usage(generateOptions);
                    return ExitCode::Input;
                }

                opts.fileName = genResult["input_file"].as<std::string>();
                if (genResult.count("out"))           opts.outFile                       = genResult["out"].as<std::string>();
                if (genResult.count("config"))        opts.generate.configFile           = genResult["config"].as<std::string>();
                if (genResult.count("signer-name"))   opts.generate.signerName           = genResult["signer-name"].as<std::string>();
                if (genResult.count("owner-name"))    opts.generate.ownerName            = genResult["owner-name"].as<std::string>();
                if (genResult.count("kid"))           opts.generate.kid                  = genResult["kid"].as<std::string>();
                if (genResult.count("pubkey"))        opts.generate.pubkeyFile           = genResult["pubkey"].as<std::string>();
                if (genResult.count("x5chain"))       opts.generate.x5chainFile          = genResult["x5chain"].as<std::string>();
                if (genResult.count("not-before"))    opts.generate.notBefore            = genResult["not-before"].as<std::string>();
                if (genResult.count("not-after"))     opts.generate.notAfter             = genResult["not-after"].as<std::string>();
                if (genResult.count("lifetime-days")) {
                    opts.generate.lifetimeDays    = genResult["lifetime-days"].as<int>();
                    opts.generate.lifetimeDaysSet = true;
                }
                if (genResult.count("refresh-uri"))   opts.generate.refreshUri           = genResult["refresh-uri"].as<std::string>();
                // Bool options with defaults; cxxopts' count() is always true.
                opts.generate.stripSelfSignedRoot       = genResult["strip-root"].as<bool>();
                opts.generate.noCheckKid                = genResult["no-check-kid"].as<bool>();
                opts.generate.allowValidityExceedsChain = genResult["allow-validity-exceeds-chain"].as<bool>();

            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_generate_usage(generateOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kDeriveTbs: {
            auto deriveTbsOptions = create_derive_tbs_options();

            if (rootResult.count("help")) {
                show_derive_tbs_usage(deriveTbsOptions);
                return ExitCode::Success;
            }

            try {
                auto dtResult = deriveTbsOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                if (dtResult.count("help")) {
                    show_derive_tbs_usage(deriveTbsOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(dtResult)) {
                    show_derive_tbs_usage(deriveTbsOptions);
                    return ExitCode::Input;
                }

                if (!dtResult.count("input_file")) {
                    std::cerr << "Error: Missing input file (poe.ctx.cbor)\n";
                    show_derive_tbs_usage(deriveTbsOptions);
                    return ExitCode::Input;
                }

                opts.fileName = dtResult["input_file"].as<std::string>();
                if (dtResult.count("out")) {
                    opts.outFile = dtResult["out"].as<std::string>();
                }
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_derive_tbs_usage(deriveTbsOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kCatSig: {
            auto catSigOptions = create_cat_sig_options();

            if (rootResult.count("help")) {
                show_cat_sig_usage(catSigOptions);
                return ExitCode::Success;
            }

            try {
                auto csResult = catSigOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                if (csResult.count("help")) {
                    show_cat_sig_usage(catSigOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(csResult)) {
                    show_cat_sig_usage(catSigOptions);
                    return ExitCode::Input;
                }

                if (!csResult.count("input_file")) {
                    std::cerr << "Error: Missing input file (poe.ctx.cbor)\n";
                    show_cat_sig_usage(catSigOptions);
                    return ExitCode::Input;
                }
                if (!csResult.count("sig")) {
                    std::cerr << "Error: Missing --sig <file> (raw 96-byte ECDSA P-384 signature)\n";
                    show_cat_sig_usage(catSigOptions);
                    return ExitCode::Input;
                }

                opts.fileName      = csResult["input_file"].as<std::string>();
                opts.signatureFile = csResult["sig"].as<std::string>();
                if (csResult.count("x5chain")) {
                    opts.x5chainFile = csResult["x5chain"].as<std::string>();
                }
                if (csResult.count("out")) {
                    opts.outFile = csResult["out"].as<std::string>();
                }
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_cat_sig_usage(catSigOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kSign: {
            auto signOptions = create_sign_options();

            if (rootResult.count("help")) {
                show_sign_usage(signOptions);
                return ExitCode::Success;
            }

            try {
                auto snResult = signOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                if (snResult.count("help")) {
                    show_sign_usage(signOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(snResult)) {
                    show_sign_usage(signOptions);
                    return ExitCode::Input;
                }

                if (!snResult.count("input_file")) {
                    std::cerr << "Error: Missing input file (poe.ctx.cbor)\n";
                    show_sign_usage(signOptions);
                    return ExitCode::Input;
                }
                if (!snResult.count("signature-provider")) {
                    std::cerr << "Error: Missing --signature-provider key:<pem>\n";
                    show_sign_usage(signOptions);
                    return ExitCode::Input;
                }

                const std::string provider =
                    snResult["signature-provider"].as<std::string>();
                if (provider.rfind("key:", 0) == 0) {
                    opts.keyFile = provider.substr(4);
                    if (opts.keyFile.empty()) {
                        std::cerr << "Error: --signature-provider 'key:' requires a PEM path\n";
                        show_sign_usage(signOptions);
                        return ExitCode::Input;
                    }
                } else if (provider.rfind("script:", 0) == 0) {
                    std::cerr << "Error: 'script:' signature provider is not yet supported\n";
                    show_sign_usage(signOptions);
                    return ExitCode::Input;
                } else {
                    std::cerr << "Error: unrecognized --signature-provider '" << provider
                              << "'; supported schemes: key:<pem>\n";
                    show_sign_usage(signOptions);
                    return ExitCode::Input;
                }

                opts.fileName = snResult["input_file"].as<std::string>();
                if (snResult.count("x5chain")) {
                    opts.x5chainFile = snResult["x5chain"].as<std::string>();
                }
                if (snResult.count("out")) {
                    opts.outFile = snResult["out"].as<std::string>();
                }
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_sign_usage(signOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kGenkey: {
            auto genkeyOptions = create_genkey_options();

            if (rootResult.count("help")) {
                show_genkey_usage(genkeyOptions);
                return ExitCode::Success;
            }

            try {
                auto gkResult = genkeyOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                if (gkResult.count("help")) {
                    show_genkey_usage(genkeyOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(gkResult)) {
                    show_genkey_usage(genkeyOptions);
                    return ExitCode::Input;
                }

                if (gkResult.count("subject"))   opts.genkey.subject  = gkResult["subject"].as<std::string>();
                if (gkResult.count("days"))    { opts.genkey.days     = gkResult["days"].as<int>();
                                                 opts.genkey.daysSet  = true; }
                if (gkResult.count("out-key"))   opts.genkey.outKey   = gkResult["out-key"].as<std::string>();
                if (gkResult.count("out-chain")) opts.genkey.outChain = gkResult["out-chain"].as<std::string>();
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_genkey_usage(genkeyOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kPrepare: {
            auto prepareOptions = create_prepare_options();

            if (rootResult.count("help")) {
                show_prepare_usage(prepareOptions);
                return ExitCode::Success;
            }

            try {
                auto prepResult = prepareOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                if (prepResult.count("help")) {
                    show_prepare_usage(prepareOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(prepResult)) {
                    show_prepare_usage(prepareOptions);
                    return ExitCode::Input;
                }

                if (!prepResult.count("input_file")) {
                    std::cerr << "Error: Missing input file (Platform Manifest / PCK cert / Quote)\n";
                    show_prepare_usage(prepareOptions);
                    return ExitCode::Input;
                }

                opts.fileName = prepResult["input_file"].as<std::string>();
                if (prepResult.count("type")) {
                    opts.inputType = prepResult["type"].as<InputType>();
                }
                opts.includeDeviceIds = prepResult.count("deviceids") > 0;

                if (prepResult.count("out-ctx")) opts.prepare.outCtxFile = prepResult["out-ctx"].as<std::string>();
                if (prepResult.count("out-tbs")) opts.prepare.outTbsFile = prepResult["out-tbs"].as<std::string>();

                if (prepResult.count("config"))        opts.generate.configFile  = prepResult["config"].as<std::string>();
                if (prepResult.count("signer-name"))   opts.generate.signerName  = prepResult["signer-name"].as<std::string>();
                if (prepResult.count("owner-name"))    opts.generate.ownerName   = prepResult["owner-name"].as<std::string>();
                if (prepResult.count("kid"))           opts.generate.kid         = prepResult["kid"].as<std::string>();
                if (prepResult.count("pubkey"))        opts.generate.pubkeyFile  = prepResult["pubkey"].as<std::string>();
                if (prepResult.count("x5chain"))       opts.generate.x5chainFile = prepResult["x5chain"].as<std::string>();
                if (prepResult.count("not-before"))    opts.generate.notBefore   = prepResult["not-before"].as<std::string>();
                if (prepResult.count("not-after"))     opts.generate.notAfter    = prepResult["not-after"].as<std::string>();
                if (prepResult.count("lifetime-days")) {
                    opts.generate.lifetimeDays    = prepResult["lifetime-days"].as<int>();
                    opts.generate.lifetimeDaysSet = true;
                }
                if (prepResult.count("refresh-uri"))   opts.generate.refreshUri  = prepResult["refresh-uri"].as<std::string>();
                if (prepResult.count("trusted-devid-provider")) {
                    opts.prepare.trustedDevidProvider =
                        prepResult["trusted-devid-provider"].as<std::string>();
                }
                if (prepResult.count("trusted-devid-provider-timeout")) {
                    opts.prepare.trustedDevidProviderTimeout =
                        prepResult["trusted-devid-provider-timeout"].as<int>();
                }
                opts.generate.stripSelfSignedRoot       = prepResult["strip-root"].as<bool>();
                opts.generate.noCheckKid                = prepResult["no-check-kid"].as<bool>();
                opts.generate.allowValidityExceedsChain = prepResult["allow-validity-exceeds-chain"].as<bool>();
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_prepare_usage(prepareOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kPrint: {
            auto printOptions = create_print_options();

            if (rootResult.count("help")) {
                show_print_usage(printOptions);
                return ExitCode::Success;
            }

            try {
                auto prResult = printOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                if (prResult.count("help")) {
                    show_print_usage(printOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(prResult)) {
                    show_print_usage(printOptions);
                    return ExitCode::Input;
                }

                if (!prResult.count("input_file")) {
                    std::cerr << "Error: Missing input file\n";
                    show_print_usage(printOptions);
                    return ExitCode::Input;
                }

                opts.fileName = prResult["input_file"].as<std::string>();
                if (prResult.count("type")) {
                    opts.print.type = prResult["type"].as<PrintArtifactType>();
                }
                opts.print.json = prResult.count("json") > 0;
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_print_usage(printOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kIssue: {
            auto issueOptions = create_issue_options();

            if (rootResult.count("help")) {
                show_issue_usage(issueOptions);
                return ExitCode::Success;
            }

            try {
                auto issueResult = issueOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                if (issueResult.count("help")) {
                    show_issue_usage(issueOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(issueResult)) {
                    show_issue_usage(issueOptions);
                    return ExitCode::Input;
                }

                if (!issueResult.count("input_file")) {
                    std::cerr << "Error: Missing input file (Platform Manifest / PCK cert / Quote)\n";
                    show_issue_usage(issueOptions);
                    return ExitCode::Input;
                }
                if (!issueResult.count("signature-provider")) {
                    std::cerr << "Error: Missing --signature-provider key:<pem>\n";
                    show_issue_usage(issueOptions);
                    return ExitCode::Input;
                }

                const std::string provider =
                    issueResult["signature-provider"].as<std::string>();
                if (provider.rfind("key:", 0) == 0) {
                    opts.keyFile = provider.substr(4);
                    if (opts.keyFile.empty()) {
                        std::cerr << "Error: --signature-provider 'key:' requires a PEM path\n";
                        show_issue_usage(issueOptions);
                        return ExitCode::Input;
                    }
                } else if (provider.rfind("script:", 0) == 0) {
                    std::cerr << "Error: 'script:' signature provider is not yet supported\n";
                    show_issue_usage(issueOptions);
                    return ExitCode::Input;
                } else {
                    std::cerr << "Error: unrecognized --signature-provider '" << provider
                              << "'; supported schemes: key:<pem>\n";
                    show_issue_usage(issueOptions);
                    return ExitCode::Input;
                }

                opts.fileName = issueResult["input_file"].as<std::string>();
                if (issueResult.count("type")) {
                    opts.inputType = issueResult["type"].as<InputType>();
                }
                opts.includeDeviceIds = issueResult.count("deviceids") > 0;

                if (issueResult.count("out")) opts.outFile = issueResult["out"].as<std::string>();

                if (issueResult.count("config"))        opts.generate.configFile  = issueResult["config"].as<std::string>();
                if (issueResult.count("signer-name"))   opts.generate.signerName  = issueResult["signer-name"].as<std::string>();
                if (issueResult.count("owner-name"))    opts.generate.ownerName   = issueResult["owner-name"].as<std::string>();
                if (issueResult.count("kid"))           opts.generate.kid         = issueResult["kid"].as<std::string>();
                if (issueResult.count("pubkey"))        opts.generate.pubkeyFile  = issueResult["pubkey"].as<std::string>();
                if (issueResult.count("x5chain"))       opts.generate.x5chainFile = issueResult["x5chain"].as<std::string>();
                if (issueResult.count("not-before"))    opts.generate.notBefore   = issueResult["not-before"].as<std::string>();
                if (issueResult.count("not-after"))     opts.generate.notAfter    = issueResult["not-after"].as<std::string>();
                if (issueResult.count("lifetime-days")) {
                    opts.generate.lifetimeDays    = issueResult["lifetime-days"].as<int>();
                    opts.generate.lifetimeDaysSet = true;
                }
                if (issueResult.count("refresh-uri"))   opts.generate.refreshUri  = issueResult["refresh-uri"].as<std::string>();
                opts.generate.stripSelfSignedRoot       = issueResult["strip-root"].as<bool>();
                opts.generate.noCheckKid                = issueResult["no-check-kid"].as<bool>();
                opts.generate.allowValidityExceedsChain = issueResult["allow-validity-exceeds-chain"].as<bool>();
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_issue_usage(issueOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kVerifyDevid: {
            auto verifyDevidOptions = create_verify_devid_options();

            if (rootResult.count("help")) {
                show_verify_devid_usage(verifyDevidOptions);
                return ExitCode::Success;
            }

            try {
                auto verifyResult = verifyDevidOptions.parse(
                    static_cast<int>(subArgv.size()), subArgv.data());

                if (verifyResult.count("help")) {
                    show_verify_devid_usage(verifyDevidOptions);
                    return ExitCode::Success;
                }

                if (has_duplicate_option(verifyResult)) {
                    show_verify_devid_usage(verifyDevidOptions);
                    return ExitCode::Input;
                }

                const auto& verifyArguments = verifyResult.unmatched();
                if (verifyArguments.size() != 1) {
                    std::cerr << "Error: 'verify-devid' accepts exactly one positional input path.\n";
                    show_verify_devid_usage(verifyDevidOptions);
                    return ExitCode::Input;
                }
                if (verifyArguments.front() != "-" && verifyArguments.front().starts_with('-')) {
                    std::cerr << "Error: Unsupported verify-devid option '" << verifyArguments.front()
                              << "'.\n";
                    show_verify_devid_usage(verifyDevidOptions);
                    return ExitCode::Input;
                }

                opts.fileName = verifyArguments.front();
                if (verifyResult.count("type")) {
                    opts.verifyDevid.type = verifyResult["type"].as<VerifyDevidInputType>();
                }
                if (verifyResult.count("config")) {
                    opts.verifyDevid.configFile = verifyResult["config"].as<std::string>();
                }
                if (verifyResult.count("trusted-devid-provider")) {
                    opts.verifyDevid.trustedDevidProvider =
                        verifyResult["trusted-devid-provider"].as<std::string>();
                }
                if (verifyResult.count("trusted-devid-provider-timeout")) {
                    opts.verifyDevid.trustedDevidProviderTimeout =
                        verifyResult["trusted-devid-provider-timeout"].as<int>();
                }
                if (verifyResult.count("pcm-trust-anchor")) {
                    opts.verifyDevid.pcmTrustAnchor =
                        verifyResult["pcm-trust-anchor"].as<std::string>();
                }
                if (verifyResult.count("out")) {
                    opts.verifyDevid.outFile = verifyResult["out"].as<std::string>();
                }
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_verify_devid_usage(verifyDevidOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        case Command::kExtract: {
            auto extractOptions = create_extract_options();

            // Short-circuit: show extract help before any pass-2 parsing so that
            // help is always shown cleanly, even when other args are invalid.
            if (rootResult.count("help")) {
                show_extract_usage(extractOptions);
                return ExitCode::Success;
            }

            try {
                // Pass 2: re-parse only subcommand tail with extract-specific schema.
                auto extractResult =
                    extractOptions.parse(static_cast<int>(subArgv.size()), subArgv.data());

                if (has_duplicate_option(extractResult)) {
                    show_extract_usage(extractOptions);
                    return ExitCode::Input;
                }

                if (!extractResult.count("input_file")) {
                    std::cerr << "Error: Missing input file\n";
                    show_extract_usage(extractOptions);
                    return ExitCode::Input;
                }

                opts.fileName = extractResult["input_file"].as<std::string>();

                if (extractResult.count("type")) {
                    opts.inputType = extractResult["type"].as<InputType>();
                } else {
                    auto detected = detect_input_type(opts.fileName);
                    if (!detected) {
                        std::cerr << "Error: --type omitted and source kind could not be "
                                     "autodetected from "
                                  << opts.fileName << "\n";
                        return ExitCode::Input;
                    }
                    opts.inputType = *detected;
                }

                if (extractResult.count("out")) {
                    opts.outFile = extractResult["out"].as<std::string>();
                }
                opts.includeDeviceIds = extractResult.count("deviceids") > 0;

                if (opts.includeDeviceIds && opts.inputType != InputType::kPM) {
                    std::cerr << "Error: --deviceids is only valid for pm inputs; "
                                 "PRIDs are not available from pck_cert or quote sources.\n";
                    return ExitCode::Input;
                }
            } catch (const cxxopts::exceptions::exception& e) {
                std::cerr << "Error parsing options: " << e.what() << '\n';
                show_extract_usage(extractOptions);
                return ExitCode::Input;
            }
            return opts;
        }

        default:
            std::cerr << "Error: Unknown command. Supported commands: extract, generate, derive-tbs, cat-sig, sign, genkey, prepare, print, issue, verify-devid, version.\n";
            show_root_usage(rootOptions);
            return ExitCode::Input;
    }
}

int main(int argc, const char* argv[]) {
    try {
        // parse the command options
        auto parseResult = parse_arg(argc, argv);
        if (auto* exitCode = std::get_if<ExitCode>(&parseResult)) {
            return static_cast<int>(*exitCode);
        }
        const auto& opts = std::get<ParsedOptions>(parseResult);

        if (opts.command == Command::kVersion) {
            std::cout << STRPRODUCTVER << '\n';
            return static_cast<int>(ExitCode::Success);
        }

        if (opts.command == Command::kGenerate) {
            GenerateParams gp;
            gp.inputFile                  = opts.fileName;
            gp.outFile                    = opts.outFile;
            gp.config                    = make_config_source(opts.generate.configFile);
            gp.signerName                 = opts.generate.signerName;
            gp.ownerName                  = opts.generate.ownerName;
            gp.kid                        = opts.generate.kid;
            gp.notBefore                  = opts.generate.notBefore;
            gp.notAfter                   = opts.generate.notAfter;
            gp.lifetimeDays               = opts.generate.lifetimeDays;
            gp.lifetimeDaysSet            = opts.generate.lifetimeDaysSet;
            gp.refreshUri                 = opts.generate.refreshUri;
            gp.x5chainFile                = opts.generate.x5chainFile;
            gp.pubkeyFile                 = opts.generate.pubkeyFile;
            gp.stripSelfSignedRoot        = opts.generate.stripSelfSignedRoot;
            gp.noCheckKid                 = opts.generate.noCheckKid;
            gp.allowValidityExceedsChain  = opts.generate.allowValidityExceedsChain;
            gp.verbose                    = opts.verbFlag;
            return static_cast<int>(run_generate(gp));
        }

        if (opts.command == Command::kDeriveTbs) {
            DeriveTbsParams dp;
            dp.inputFile = opts.fileName;
            dp.outFile   = opts.outFile;
            dp.verbose   = opts.verbFlag;
            return static_cast<int>(run_derive_tbs(dp));
        }

        if (opts.command == Command::kCatSig) {
            CatSigParams cp;
            cp.inputFile     = opts.fileName;
            cp.signatureFile = opts.signatureFile;
            cp.x5chainFile   = opts.x5chainFile;
            cp.outFile       = opts.outFile;
            cp.verbose       = opts.verbFlag;
            return static_cast<int>(run_cat_sig(cp));
        }

        if (opts.command == Command::kSign) {
            SignParams sp;
            sp.inputFile = opts.fileName;
            sp.keyFile   = opts.keyFile;
            sp.x5chainFile = opts.x5chainFile;
            sp.outFile   = opts.outFile;
            sp.verbose   = opts.verbFlag;
            return static_cast<int>(run_sign(sp));
        }

        if (opts.command == Command::kGenkey) {
            GenkeyParams gkp;
            gkp.subject  = opts.genkey.subject.empty()
                               ? std::string(kGenkeyDefaultSubject)  : opts.genkey.subject;
            gkp.days     = opts.genkey.daysSet
                               ? opts.genkey.days                    : kGenkeyDefaultDays;
            gkp.outKey   = opts.genkey.outKey.empty()
                               ? std::string(kGenkeyDefaultOutKey)   : opts.genkey.outKey;
            gkp.outChain = opts.genkey.outChain.empty()
                               ? std::string(kGenkeyDefaultOutChain) : opts.genkey.outChain;
            gkp.verbose  = opts.verbFlag;
            return static_cast<int>(run_genkey(gkp));
        }

        if (opts.command == Command::kPrepare) {
            PrepareParams pp;
            pp.inputFile                 = opts.fileName;
            pp.type                      = opts.inputType;
            pp.includeDeviceIds          = opts.includeDeviceIds;
            pp.configFile                = opts.generate.configFile;
            pp.signerName                = opts.generate.signerName;
            pp.ownerName                 = opts.generate.ownerName;
            pp.kid                       = opts.generate.kid;
            pp.notBefore                 = opts.generate.notBefore;
            pp.notAfter                  = opts.generate.notAfter;
            pp.lifetimeDays              = opts.generate.lifetimeDays;
            pp.lifetimeDaysSet           = opts.generate.lifetimeDaysSet;
            pp.refreshUri                = opts.generate.refreshUri;
            pp.x5chainFile               = opts.generate.x5chainFile;
            pp.pubkeyFile                = opts.generate.pubkeyFile;
            pp.stripSelfSignedRoot       = opts.generate.stripSelfSignedRoot;
            pp.noCheckKid                = opts.generate.noCheckKid;
            pp.allowValidityExceedsChain = opts.generate.allowValidityExceedsChain;
            pp.trustedDevidProvider      = opts.prepare.trustedDevidProvider;
            pp.trustedDevidProviderTimeout = opts.prepare.trustedDevidProviderTimeout;
            pp.outCtxFile                = opts.prepare.outCtxFile;
            pp.outTbsFile                = opts.prepare.outTbsFile;
            pp.verbose                   = opts.verbFlag;
            return static_cast<int>(run_prepare(pp));
        }

        if (opts.command == Command::kPrint) {
            PrintParams pp;
            pp.inputFile = opts.fileName;
            pp.type      = opts.print.type;
            pp.json      = opts.print.json;
            pp.verbose   = opts.verbFlag;
            return static_cast<int>(run_print(pp));
        }

        if (opts.command == Command::kIssue) {
            IssueParams ip;
            ip.inputFile                 = opts.fileName;
            ip.type                      = opts.inputType;
            ip.includeDeviceIds          = opts.includeDeviceIds;
            ip.configFile                = opts.generate.configFile;
            ip.signerName                = opts.generate.signerName;
            ip.ownerName                 = opts.generate.ownerName;
            ip.kid                       = opts.generate.kid;
            ip.notBefore                 = opts.generate.notBefore;
            ip.notAfter                  = opts.generate.notAfter;
            ip.lifetimeDays              = opts.generate.lifetimeDays;
            ip.lifetimeDaysSet           = opts.generate.lifetimeDaysSet;
            ip.refreshUri                = opts.generate.refreshUri;
            ip.x5chainFile               = opts.generate.x5chainFile;
            ip.pubkeyFile                = opts.generate.pubkeyFile;
            ip.stripSelfSignedRoot       = opts.generate.stripSelfSignedRoot;
            ip.noCheckKid                = opts.generate.noCheckKid;
            ip.allowValidityExceedsChain = opts.generate.allowValidityExceedsChain;
            ip.keyFile                   = opts.keyFile;
            ip.outFile                   = opts.outFile;
            ip.verbose                   = opts.verbFlag;
            return static_cast<int>(run_issue(ip));
        }

        if (opts.command == Command::kVerifyDevid) {
            VerifyDevidParams vp;
            vp.inputFile                    = opts.fileName;
            vp.type                         = opts.verifyDevid.type;
            vp.config                      = make_config_source(opts.verifyDevid.configFile);
            vp.trustedDevidProvider        = opts.verifyDevid.trustedDevidProvider;
            vp.trustedDevidProviderTimeout = opts.verifyDevid.trustedDevidProviderTimeout;
            vp.pcmTrustAnchor              = opts.verifyDevid.pcmTrustAnchor;
            vp.outFile                     = opts.verifyDevid.outFile;
            vp.verbose                      = opts.verbFlag;
            return static_cast<int>(run_verify_devid(vp));
        }

        if (opts.command != Command::kExtract) {
            std::cerr << "Error: Unsupported command. Supported commands: extract, generate, derive-tbs, cat-sig, sign, genkey, prepare, print, issue, verify-devid, version.\n";
            return static_cast<int>(ExitCode::Input);
        }

        return static_cast<int>(run_extract(opts.inputType, opts.fileName, opts.verbFlag,
                                            opts.outFile, opts.includeDeviceIds));
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: Unexpected exception: " << e.what() << '\n';
        return static_cast<int>(ExitCode::Internal);
    } catch (...) {
        std::cerr << "[ERROR]: Unknown unexpected exception.\n";
        return static_cast<int>(ExitCode::Internal);
    }
}
