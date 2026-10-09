/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cbor.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "openssl_utils.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::gen {

// ---- RAII owners ------------------------------------------------------------

// libcbor item tree returned by cbor_load.
struct CborLoadDeleter {
    void operator()(cbor_item_t* p) const noexcept {
        if (p) cbor_decref(&p);
    }
};
using CborLoaded = std::unique_ptr<cbor_item_t, CborLoadDeleter>;

// OpenSSL handles. Kept in the public header so command code can pass owned
// keys/certs across cose_utils boundaries without leaking implementation types.
template <typename T, void (*Free)(T*)>
struct OsslDeleter { void operator()(T* p) const noexcept { if (p) Free(p); } };

// Alias the shared owners so cose_utils and its callers use a single EVP_PKEY /
// X509 owner type (avoids a duplicate alias that clashes at include sites).
using EvpPkeyPtr = intel::dcap::poe::shared::EVPKeyPtr;
using X509Ptr    = intel::dcap::poe::shared::X509Ptr;

// ---- COSE / CBOR helpers ---------------------------------------------------

// Parsed ctx envelope. The libcbor item tree owns the outer #6.kPoeCtxTag
// wrapper; `inner_map` is a non-owning pointer into it. Diagnostic fields
// carry the producer-side ctx-syntax-version / tool-version for logging.
struct CtxEnvelope {
    CborLoaded            ctx;
    cbor_item_t*          inner_map = nullptr;
    std::vector<uint8_t>  protected_bstr;
    std::vector<uint8_t>  payload_bstr;
    std::uint64_t         syntax_version = 0;
    std::string           tool_version;
};

// Read `path`, parse it as CBOR, validate the outer tag and required keys,
// and gate on ctx-syntax-version. Throws on any I/O, parse, shape, or
// version-mismatch error.
[[nodiscard]] CtxEnvelope load_ctx_envelope(const std::string& path);

// As load_ctx_envelope, but parses an already-read byte buffer. `source_label`
// is used only in error messages (typically the originating file path). Lets a
// caller that has already read the file (e.g. print autodetection) decode the
// ctx envelope without a second read of the same path. Throws on any parse,
// shape, or version-mismatch error.
[[nodiscard]] CtxEnvelope decode_ctx_envelope(const std::vector<uint8_t>& ctx_bytes,
                                              const std::string& source_label);

// Read a definite bstr at integer `key`; `what` labels the value in errors.
[[nodiscard]] std::vector<uint8_t> extract_bstr_at(cbor_item_t* map, uint64_t key,
                                                   std::string_view what);

// COSE Sig_Structure (RFC 9052 §4.4): ["Signature1", protected, h'', payload].
[[nodiscard]] std::vector<uint8_t> compute_tbs(const std::vector<uint8_t>& protected_bstr,
                                               const std::vector<uint8_t>& payload_bstr);

// Result of reading the x5chain entry (poe-ctx-map key 5).
//   chain non-empty       : embedded DER certificates, in chain order
//   chain empty + deferred: producer wrote the "x5chain-deferred" marker
//   absent                : poe-ctx-map has no key 5 (caller decides)
struct CtxX5Chain {
    std::vector<std::vector<uint8_t>> chain;
    bool                              deferred = false;
    bool                              present  = false;
};

// Read poe-ctx-map key 5. Throws on malformed shapes; missing key returns
// a CtxX5Chain with present=false.
[[nodiscard]] CtxX5Chain extract_x5chain(cbor_item_t* ctx_map);

// Read the COSE `kid` (protected-header label 4) from a serialized protected
// header. Returns std::nullopt when the header carries no kid (or it is not a
// definite byte-string). Throws only when `protected_bstr` is not a valid CBOR
// map. Used to cross-check the ctx-frozen kid against the shipping x5chain leaf.
[[nodiscard]] std::optional<std::vector<uint8_t>> extract_protected_header_kid(
    const std::vector<uint8_t>& protected_bstr);

// COSE algorithm display name shared by `print` and signing diagnostics.
// Unknown integer IDs are rendered as `alg(<id>)`.
[[nodiscard]] std::string cose_algorithm_name(std::int64_t alg);

// Best-effort name for protected-header `alg` (label 1). Returns "unknown"
// when the header or algorithm metadata is missing or malformed; this is for
// diagnostics only and does not participate in sign/verify policy.
[[nodiscard]] std::string protected_header_algorithm_name(
    const std::vector<uint8_t>& protected_bstr);

// Signing-key locator surfaced by `derive-tbs` so the operator can route the
// TBS to the correct external-signer slot without re-parsing the ctx envelope.
//   kidHex              : hex of the frozen protected-header kid (label 4);
//                         empty when the header carries no kid.
//   x5chainDeferred     : true when the ctx has no embedded leaf (deferred
//                         marker, or no x5chain at all) -- the signer cert
//                         chain is supplied to `cat-sig --x5chain` (or
//                         `sign --x5chain`) after signing; the kid alone does
//                         not tell cat-sig which leaf to embed.
//   leafSubjectCn       : embedded leaf certificate subject CN, when present.
//   leafSubjectKeyIdHex : embedded leaf SubjectKeyIdentifier as full hex, when
//                         the certificate carries that extension.
struct SigningKeyLocator {
    std::string                kidHex;
    bool                       x5chainDeferred = false;
    std::optional<std::string> leafSubjectCn;
    std::optional<std::string> leafSubjectKeyIdHex;
};

// Build the signing-key locator from a parsed ctx envelope. Reads the frozen
// kid and the x5chain entry; when a leaf cert is embedded, parses it for its
// CN and SubjectKeyIdentifier. May throw std::runtime_error on malformed CBOR
// shapes (protected header or x5chain) or invalid DER X.509 in the embedded leaf.
[[nodiscard]] SigningKeyLocator extract_signing_key_locator(const CtxEnvelope& env);

// Verify ES384 (raw r||s, 96B) over `tbs` against the key in `cert_der`.
// Input must already be raw — use require_raw_es384_signature() to validate
// externally supplied input.
// Returns true on a cryptographic match, false on a pure verify-mismatch
// (a normal control-flow outcome — not an exception). Throws on provider /
// library failures: bad cert, non-ES384 key, OpenSSL alloc/init errors, or
// EVP_DigestVerifyFinal returning a negative value.
[[nodiscard]] bool verify_ecdsa_es384_raw(const std::vector<uint8_t>& cert_der,
                                          const std::vector<uint8_t>& tbs,
                                          const std::vector<uint8_t>& raw_sig);

// Validate an externally supplied ES384 signature. Phase 2 accepts raw 96-byte
// r||s only: DER-encoded or wrong-length input is rejected. Returns the bytes
// unchanged on success; throws std::runtime_error otherwise.
[[nodiscard]] std::vector<uint8_t> require_raw_es384_signature(
    const std::vector<uint8_t>& bytes);

// Untagged COSE_Sign1 (RFC 9052 §4): [protected, {33: x5chain}, payload, sig].
// `raw_sig` is embedded verbatim (raw 96B r||s for ES384).
[[nodiscard]] std::vector<uint8_t> build_cose_sign1(
    const std::vector<uint8_t>& protected_bstr,
    const std::vector<std::vector<uint8_t>>& x5chain,
    const std::vector<uint8_t>& payload_bstr,
    const std::vector<uint8_t>& raw_sig);

// ---- ES384 in-process signing helpers (used by `sign` command) ------------

// Load an unencrypted PEM EC P-384 private key. Throws with a clear message if
// the key is encrypted, wrong curve, not an EC key, or readable by group or
// other (which is refused; restrict it with chmod 600). The PEM bytes are read
// into a locked buffer that is cleansed before release.
[[nodiscard]] EvpPkeyPtr load_ec_p384_private_key(const std::string& path);

// Subject common name of a DER X.509 certificate, or nullopt if absent or malformed.
[[nodiscard]] std::optional<std::string> subject_common_name(
    const std::vector<uint8_t>& cert_der);

// Verify that `pkey` is the private counterpart of the public key in `cert_der`.
// Throws on mismatch or malformed certificate.
void assert_key_matches_cert(EVP_PKEY* pkey, const std::vector<uint8_t>& cert_der);

// COSE Key Thumbprint of an EC P-384 public key, SHA-384 (RFC 9679): SHA-384 over
// the canonical CBOR COSE_Key { 1: 2, -1: 2, -2: <X>, -3: <Y> }. This is the
// default COSE `kid` value (header label 4). Throws on non-EC / non-P-384 keys
// or any OpenSSL failure.
[[nodiscard]] std::vector<uint8_t> cose_key_thumbprint_sha384(EVP_PKEY* pkey);

// Sign `tbs` with ES384 (SHA-384 + ECDSA P-384), returning canonical raw 96B
// r||s as embedded in COSE_Sign1. Throws on any OpenSSL failure.
[[nodiscard]] std::vector<uint8_t> sign_ecdsa_es384_raw(
    EVP_PKEY* pkey, const std::vector<uint8_t>& tbs);

}  // namespace intel::dcap::poe::gen
