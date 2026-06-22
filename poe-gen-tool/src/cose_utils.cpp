/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cose_utils.h"

#include "cbor_helpers.h"
#include "constants.h"
#include "utility.h"

#include <cbor.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::tools::poe {

namespace {

// Find the value for integer `key` in a CBOR map. Returns nullptr if absent.
// Caller validates the value's type against the schema.
cbor_item_t* find_value_for_key(cbor_item_t* map, std::uint64_t key) {
    const std::span<cbor_pair> pairs(cbor_map_handle(map), cbor_map_size(map));
    const auto match = std::find_if(pairs.begin(), pairs.end(),
        [key](const cbor_pair& pair) {
            return cbor_isa_uint(pair.key) && cbor_get_int(pair.key) == key;
        });
    return match != pairs.end() ? match->value : nullptr;
}

// ─── OpenSSL RAII (file-scope; not exposed to callers) ───────────────────────
// EvpPkeyPtr / X509Ptr live in cose_utils.h since they cross the API boundary.
template <typename T, void (*Free)(T*)>
struct OsslDeleter { void operator()(T* p) const noexcept { if (p) Free(p); } };

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, OsslDeleter<EVP_MD_CTX, EVP_MD_CTX_free>>;
using EcdsaSigPtr = std::unique_ptr<ECDSA_SIG,  OsslDeleter<ECDSA_SIG,  ECDSA_SIG_free>>;
using BnPtr       = std::unique_ptr<BIGNUM,     OsslDeleter<BIGNUM,     BN_free>>;

// ECDSA P-384 signature dimensions. r and s are each 48 bytes (P-384 field
// size); raw concatenation r||s is 96 bytes.
constexpr std::size_t kEs384HalfSize    = 48;
constexpr std::size_t kEs384RawSigSize  = 2 * kEs384HalfSize;

// Raw r||s (96B) → ASN.1 DER as accepted by EVP_DigestVerifyFinal for ES384.
std::vector<uint8_t> ecdsa_raw_to_der(const std::vector<uint8_t>& raw) {
    if (raw.size() != kEs384RawSigSize) {
        throw std::runtime_error(
            "signature size is " + std::to_string(raw.size()) +
            " bytes; expected exactly " + std::to_string(kEs384RawSigSize) +
            " (raw ECDSA P-384 r||s)");
    }
    BnPtr r{BN_bin2bn(raw.data(),                  kEs384HalfSize, nullptr)};
    BnPtr s{BN_bin2bn(raw.data() + kEs384HalfSize, kEs384HalfSize, nullptr)};
    if (!r || !s) throw std::runtime_error("BN_bin2bn failed while parsing raw ECDSA signature");

    EcdsaSigPtr sig{ECDSA_SIG_new()};
    if (!sig) throw std::runtime_error("ECDSA_SIG_new failed");
    if (ECDSA_SIG_set0(sig.get(), r.get(), s.get()) != 1) {
        throw std::runtime_error("ECDSA_SIG_set0 failed");
    }
    (void)r.release();
    (void)s.release();

    const int der_len = i2d_ECDSA_SIG(sig.get(), nullptr);
    if (der_len <= 0) throw std::runtime_error("i2d_ECDSA_SIG length probe failed");
    std::vector<uint8_t> der(static_cast<std::size_t>(der_len));
    uint8_t* p = der.data();
    if (i2d_ECDSA_SIG(sig.get(), &p) != der_len) {
        throw std::runtime_error("i2d_ECDSA_SIG encoding length mismatch");
    }
    return der;
}

// DER `Ecdsa-Sig-Value` → raw r||s (96B for ES384). Pads each integer to 48B.
std::vector<uint8_t> ecdsa_der_to_raw(const std::vector<uint8_t>& der) {
    const uint8_t* p = der.data();
    EcdsaSigPtr sig{d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()))};
    if (!sig) {
        throw std::runtime_error(
            "signature is neither " + std::to_string(kEs384RawSigSize) +
            "-byte raw ES384 (r||s) nor a valid ASN.1 DER ECDSA-Sig-Value "
            "(got " + std::to_string(der.size()) + " bytes)");
    }
    const BIGNUM* r = nullptr;
    const BIGNUM* s = nullptr;
    ECDSA_SIG_get0(sig.get(), &r, &s);
    if (!r || !s) throw std::runtime_error("ECDSA_SIG_get0 returned null component");
    if (BN_num_bytes(r) > static_cast<int>(kEs384HalfSize) ||
        BN_num_bytes(s) > static_cast<int>(kEs384HalfSize)) {
        throw std::runtime_error(
            "DER signature integer larger than " + std::to_string(kEs384HalfSize) +
            " bytes; not a P-384 ECDSA signature");
    }
    std::vector<uint8_t> raw(kEs384RawSigSize, 0);
    if (BN_bn2binpad(r, raw.data(),                  kEs384HalfSize) != static_cast<int>(kEs384HalfSize) ||
        BN_bn2binpad(s, raw.data() + kEs384HalfSize, kEs384HalfSize) != static_cast<int>(kEs384HalfSize)) {
        throw std::runtime_error("BN_bn2binpad failed for DER→raw conversion");
    }
    return raw;
}

}  // namespace

std::vector<uint8_t> normalize_es384_signature(const std::vector<uint8_t>& bytes) {
    if (bytes.size() == kEs384RawSigSize) {
        return bytes;
    }
    return ecdsa_der_to_raw(bytes);
}

CtxEnvelope load_ctx_envelope(const std::string& path) {
    const auto ctx_bytes = read_file_bytes(path);
    cbor_load_result load_result{};
    CborLoaded ctx(cbor_load(ctx_bytes.data(), ctx_bytes.size(), &load_result));
    if (load_result.error.code != CBOR_ERR_NONE || !ctx) {
        throw std::runtime_error("'" + path + "' is not valid CBOR (libcbor error code " +
                                 std::to_string(load_result.error.code) + ")");
    }
    if (!cbor_isa_tag(ctx.get())) {
        throw std::runtime_error(
            "'" + path + "' is not a tagged ctx envelope (expected #6." +
            std::to_string(constants::kPoeCtxTag) + ")");
    }
    const std::uint64_t outer_tag = cbor_tag_value(ctx.get());
    if (outer_tag != constants::kPoeCtxTag) {
        throw std::runtime_error(
            "'" + path + "' has wrong CBOR tag: got " + std::to_string(outer_tag) +
            ", expected " + std::to_string(constants::kPoeCtxTag));
    }
    cbor_item_t* inner = cbor_tag_item(ctx.get());
    if (!cbor_isa_map(inner)) {
        throw std::runtime_error("'" + path + "' tag content is not a CBOR map");
    }

    cbor_item_t* syntax_ver_item = find_value_for_key(inner, constants::kCtxKeySyntaxVersion);
    if (!syntax_ver_item) {
        throw std::runtime_error("ctx envelope: missing ctx-syntax-version (key " +
                                 std::to_string(constants::kCtxKeySyntaxVersion) + ")");
    }
    if (!cbor_isa_uint(syntax_ver_item)) {
        throw std::runtime_error("ctx envelope: ctx-syntax-version is not a uint");
    }
    const std::uint64_t syntax_ver = cbor_get_int(syntax_ver_item);

    cbor_item_t* tool_ver_item = find_value_for_key(inner, constants::kCtxKeyToolVersion);
    if (!tool_ver_item) {
        throw std::runtime_error("ctx envelope: missing tool-version (key " +
                                 std::to_string(constants::kCtxKeyToolVersion) + ")");
    }
    if (!cbor_isa_string(tool_ver_item) || cbor_string_is_indefinite(tool_ver_item)) {
        throw std::runtime_error("ctx envelope: tool-version is not a definite tstr");
    }
    std::string tool_ver(
        reinterpret_cast<const char*>(cbor_string_handle(tool_ver_item)),
        cbor_string_length(tool_ver_item));

    if (syntax_ver != constants::kCtxSyntaxVersion) {
        throw std::runtime_error(
            "Unsupported ctx-syntax-version: rejected=" + std::to_string(syntax_ver) +
            ", accepted=[" + std::to_string(constants::kCtxSyntaxVersion) +
            "], producer tool-version=\"" + tool_ver +
            "\", local tool-version=\"" + std::string(constants::kToolVersion) + "\"");
    }

    auto prot_bytes = extract_bstr_at(inner, constants::kCtxKeyProtected, "protected header");
    auto pay_bytes  = extract_bstr_at(inner, constants::kCtxKeyPayload,   "payload");
    return {std::move(ctx), inner, std::move(prot_bytes), std::move(pay_bytes),
            syntax_ver, std::move(tool_ver)};
}

std::vector<uint8_t> extract_bstr_at(cbor_item_t* map, uint64_t key, std::string_view what) {
    cbor_item_t* value = find_value_for_key(map, key);
    if (!value) {
        throw std::runtime_error("ctx envelope: missing required " + std::string(what) +
                                 " (key " + std::to_string(key) + ")");
    }
    if (!cbor_isa_bytestring(value) || cbor_bytestring_is_indefinite(value)) {
        throw std::runtime_error(
            "ctx envelope: " + std::string(what) +
            " (key " + std::to_string(key) + ") is not a definite byte-string");
    }
    const auto* data = cbor_bytestring_handle(value);
    const auto length = cbor_bytestring_length(value);
    return std::vector<uint8_t>(data, data + length);
}

std::vector<uint8_t> compute_tbs(const std::vector<uint8_t>& protected_bstr,
                                 const std::vector<uint8_t>& payload_bstr) {
    using namespace cbor_helpers;
    auto arr = cbor_arr(4);
    arr_push(arr.get(), cbor_tstr("Signature1"));
    arr_push(arr.get(), cbor_bstr(protected_bstr));
    arr_push(arr.get(), cbor_bstr_copy(nullptr, 0));   // external_aad = empty bstr
    arr_push(arr.get(), cbor_bstr(payload_bstr));
    return serialize(std::move(arr));
}

static std::vector<std::vector<uint8_t>> parse_x5chain_array(cbor_item_t* array_item) {
    if (!cbor_isa_array(array_item)) {
        throw std::runtime_error("ctx envelope x5chain is not a CBOR array");
    }
    const std::size_t cert_count = cbor_array_size(array_item);
    if (cert_count == 0) {
        throw std::runtime_error("ctx envelope x5chain array is empty");
    }
    const std::span<cbor_item_t*> entries(cbor_array_handle(array_item), cert_count);
    std::vector<std::vector<uint8_t>> chain;
    chain.reserve(cert_count);
    for (std::size_t cert_index = 0; cert_index < cert_count; ++cert_index) {
        cbor_item_t* entry = entries[cert_index];
        if (!cbor_isa_bytestring(entry) || cbor_bytestring_is_indefinite(entry)) {
            throw std::runtime_error("ctx envelope x5chain entry " +
                                     std::to_string(cert_index) + " is not a definite bstr");
        }
        const auto* data = cbor_bytestring_handle(entry);
        const auto length = cbor_bytestring_length(entry);
        const uint8_t* parse_ptr = data;
        X509Ptr cert{d2i_X509(nullptr, &parse_ptr, static_cast<long>(length))};
        if (!cert) {
            throw std::runtime_error("ctx envelope x5chain entry " +
                                     std::to_string(cert_index) +
                                     " is not valid DER X.509");
        }
        if (parse_ptr != data + length) {
            throw std::runtime_error("ctx envelope x5chain entry " +
                                     std::to_string(cert_index) +
                                     " has trailing bytes after DER X.509");
        }
        chain.emplace_back(data, data + length);
    }
    return chain;
}

CtxX5Chain extract_x5chain(cbor_item_t* ctx_map) {
    cbor_item_t* value = find_value_for_key(ctx_map, constants::kCtxKeyX5Chain);
    if (!value) {
        return CtxX5Chain{{}, /*deferred=*/false, /*present=*/false};
    }
    if (cbor_isa_string(value) && !cbor_string_is_indefinite(value)) {
        std::string text(reinterpret_cast<const char*>(cbor_string_handle(value)),
                         cbor_string_length(value));
        if (text != constants::kX5ChainDeferredMarker) {
            throw std::runtime_error(
                "ctx envelope x5chain tstr has unknown value: \"" + text + "\"");
        }
        return CtxX5Chain{{}, /*deferred=*/true, /*present=*/true};
    }
    return CtxX5Chain{parse_x5chain_array(value), /*deferred=*/false, /*present=*/true};
}

bool verify_ecdsa_es384_raw(const std::vector<uint8_t>& cert_der,
                            const std::vector<uint8_t>& tbs,
                            const std::vector<uint8_t>& raw_sig) {
    const auto sig_der = ecdsa_raw_to_der(raw_sig);

    const uint8_t* cert_p = cert_der.data();
    X509Ptr cert{d2i_X509(nullptr, &cert_p, static_cast<long>(cert_der.size()))};
    if (!cert) {
        throw std::runtime_error("certificate is not valid DER X.509");
    }
    EvpPkeyPtr pkey{X509_get_pubkey(cert.get())};
    if (!pkey) {
        throw std::runtime_error("failed to extract public key from certificate");
    }
    EvpMdCtxPtr ctx{EVP_MD_CTX_new()};
    if (!ctx) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha384(),
                             nullptr, pkey.get()) != 1) {
        throw std::runtime_error("EVP_DigestVerifyInit failed (key is not "
                                 "ES384-compatible — expected EC P-384)");
    }
    if (EVP_DigestVerifyUpdate(ctx.get(), tbs.data(), tbs.size()) != 1) {
        throw std::runtime_error("EVP_DigestVerifyUpdate failed");
    }
    switch (EVP_DigestVerifyFinal(ctx.get(), sig_der.data(), sig_der.size())) {
        case 1:  return true;   // signature matches key + tbs
        case 0:  return false;  // signature does not match (normal flow, not an error)
        default: throw std::runtime_error("EVP_DigestVerifyFinal failed (OpenSSL provider error)");
    }
}

std::vector<uint8_t> build_cose_sign1(
    const std::vector<uint8_t>& protected_bstr,
    const std::vector<std::vector<uint8_t>>& x5chain,
    const std::vector<uint8_t>& payload_bstr,
    const std::vector<uint8_t>& raw_sig)
{
    using namespace cbor_helpers;
    auto sign1 = cbor_arr(4);
    arr_push(sign1.get(), cbor_bstr(protected_bstr));

    auto unprot = cbor_map(1);
    auto chain  = cbor_arr(x5chain.size());
    for (const auto& der : x5chain) {
        arr_push(chain.get(), cbor_bstr(der));
    }
    map_add(unprot.get(), cbor_u(33), std::move(chain));
    arr_push(sign1.get(), std::move(unprot));

    arr_push(sign1.get(), cbor_bstr(payload_bstr));
    arr_push(sign1.get(), cbor_bstr(raw_sig));
    return serialize(std::move(sign1));
}

namespace {

struct BioDeleter { void operator()(BIO* b) const noexcept { if (b) BIO_free_all(b); } };
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

// Refuse any prompt for a passphrase — we want a hard, deterministic error on
// encrypted keys so the user takes the explicit decrypt step instead of being
// surprised by an interactive prompt mid-pipeline.
int refuse_pem_password(char*, int, int, void*) { return 0; }

// Peek the first line of `path` and return true if it looks like an OpenSSL
// encrypted PEM. Used only to upgrade the error message after a load failure.
bool looks_like_encrypted_pem(const std::string& path) {
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    std::getline(f, line);
    if (line.find("BEGIN ENCRYPTED PRIVATE KEY") != std::string::npos) return true;
    // Legacy PKCS#1 / SEC1 form: header + "Proc-Type: 4,ENCRYPTED" below.
    for (int i = 0; i < 6 && std::getline(f, line); ++i) {
        if (line.find("ENCRYPTED") != std::string::npos) return true;
    }
    return false;
}

}  // namespace

EvpPkeyPtr load_ec_p384_private_key(const std::string& path) {
    BioPtr bio{BIO_new_file(path.c_str(), "r")};
    if (!bio) {
        throw std::runtime_error("cannot open private key file '" + path + "'");
    }
    EvpPkeyPtr pkey{PEM_read_bio_PrivateKey(bio.get(), nullptr,
                                            &refuse_pem_password, nullptr)};
    if (!pkey) {
        if (looks_like_encrypted_pem(path)) {
            throw std::runtime_error(
                "private key '" + path + "' is encrypted; decrypt it first (e.g. "
                "`openssl pkey -in " + path + " -out " + path + ".dec`) or use the "
                "external-signer flow (derive-tbs + cat-sig)");
        }
        throw std::runtime_error(
            "failed to load PEM private key from '" + path + "' (not a valid PEM)");
    }
    if (EVP_PKEY_get_base_id(pkey.get()) != EVP_PKEY_EC) {
        throw std::runtime_error(
            "private key '" + path + "' is not an EC key (ES384 requires EC P-384)");
    }
    char group[80] = {0};
    std::size_t gl = 0;
    if (EVP_PKEY_get_group_name(pkey.get(), group, sizeof(group), &gl) != 1) {
        throw std::runtime_error(
            "private key '" + path + "' has no group name (not on a named curve)");
    }
    const std::string_view name(group, gl);
    if (name != "P-384" && name != "secp384r1") {
        throw std::runtime_error(
            "private key '" + path + "' is not on curve P-384 (got '" +
            std::string(name) + "'); ES384 requires P-384");
    }
    return pkey;
}

void assert_key_matches_cert(EVP_PKEY* pkey, const std::vector<uint8_t>& cert_der) {
    const uint8_t* p = cert_der.data();
    X509Ptr cert{d2i_X509(nullptr, &p, static_cast<long>(cert_der.size()))};
    if (!cert) {
        throw std::runtime_error("certificate is not valid DER X.509");
    }
    EvpPkeyPtr cert_pub{X509_get_pubkey(cert.get())};
    if (!cert_pub) {
        throw std::runtime_error("failed to extract public key from certificate");
    }
    if (EVP_PKEY_eq(pkey, cert_pub.get()) != 1) {
        throw std::runtime_error(
            "private key does not match the public key in the certificate; refusing "
            "to sign a CoRIM that would be rejected by the verifier");
    }
}

std::vector<uint8_t> sign_ecdsa_es384_raw(EVP_PKEY* pkey,
                                          const std::vector<uint8_t>& tbs) {
    EvpMdCtxPtr ctx{EVP_MD_CTX_new()};
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");
    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha384(), nullptr, pkey) != 1) {
        throw std::runtime_error("EVP_DigestSignInit failed");
    }
    if (EVP_DigestSignUpdate(ctx.get(), tbs.data(), tbs.size()) != 1) {
        throw std::runtime_error("EVP_DigestSignUpdate failed");
    }
    std::size_t der_len = 0;
    if (EVP_DigestSignFinal(ctx.get(), nullptr, &der_len) != 1) {
        throw std::runtime_error("EVP_DigestSignFinal length probe failed");
    }
    std::vector<uint8_t> der(der_len);
    if (EVP_DigestSignFinal(ctx.get(), der.data(), &der_len) != 1) {
        throw std::runtime_error("EVP_DigestSignFinal failed");
    }
    der.resize(der_len);
    return ecdsa_der_to_raw(der);
}

}  // namespace intel::tools::poe
