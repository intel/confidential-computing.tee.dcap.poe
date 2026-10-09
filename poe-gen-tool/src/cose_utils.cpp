/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cose_utils.h"

#include "cbor_helpers.h"
#include "constants.h"
#include "utility.h"
#include "openssl_utils.h"

#include <cbor.h>
#include <cbor/common.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {

namespace {

namespace shared = intel::dcap::poe::shared;

// Find the value for integer `key` in a CBOR map. Returns nullptr if absent.
cbor_item_t* find_value_for_key(cbor_item_t* map, std::uint64_t key) {
    const std::span<cbor_pair> pairs(cbor_map_handle(map), cbor_map_size(map));
    const auto match = std::find_if(pairs.begin(), pairs.end(),
        [key](const cbor_pair& pair) {
            return cbor_isa_uint(pair.key) && cbor_get_int(pair.key) == key;
        });
    return match != pairs.end() ? match->value : nullptr;
}

// OpenSSL RAII helpers.
template <typename T, void (*Free)(T*)>
struct OsslDeleter { void operator()(T* p) const noexcept { if (p) Free(p); } };

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, OsslDeleter<EVP_MD_CTX, EVP_MD_CTX_free>>;
using EcdsaSigPtr = std::unique_ptr<ECDSA_SIG,  OsslDeleter<ECDSA_SIG,  ECDSA_SIG_free>>;
using BnPtr       = std::unique_ptr<BIGNUM,     OsslDeleter<BIGNUM,     BN_free>>;

// ECDSA P-384 signature dimensions.
constexpr std::size_t kEs384HalfSize    = 48;
constexpr std::size_t kEs384RawSigSize  = 2 * kEs384HalfSize;

// Convert a raw ES384 signature to ASN.1 DER.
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

// Convert a DER ECDSA signature to raw ES384 form.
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

bool is_complete_der_ecdsa_sig(const std::vector<uint8_t>& bytes) {
    if (bytes.empty()) return false;
    const uint8_t* p = bytes.data();
    EcdsaSigPtr sig{d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(bytes.size()))};
    return sig && p == bytes.data() + bytes.size();
}

}  // namespace

std::vector<uint8_t> require_raw_es384_signature(const std::vector<uint8_t>& bytes) {
    if (bytes.size() != kEs384RawSigSize) {
        std::string detail =
            "external ES384 signature is " + std::to_string(bytes.size()) +
            " bytes; expected exactly " + std::to_string(kEs384RawSigSize) +
            " bytes of raw r||s";
        if (is_complete_der_ecdsa_sig(bytes)) {
            detail += " (input is ASN.1 DER-encoded; DER signatures are "
                      "rejected -- supply the raw r||s form)";
        }
        throw std::runtime_error(detail);
    }
    if (is_complete_der_ecdsa_sig(bytes)) {
        throw std::runtime_error(
            "external ES384 signature is " + std::to_string(kEs384RawSigSize) +
            " bytes but parses as ASN.1 DER; DER signatures are rejected -- "
            "supply the raw r||s form");
    }
    return bytes;
}

CtxEnvelope load_ctx_envelope(const std::string& path) {
    const auto ctx_bytes = read_file_bytes(path);
    return decode_ctx_envelope(ctx_bytes, path);
}

CtxEnvelope decode_ctx_envelope(const std::vector<uint8_t>& ctx_bytes,
                                const std::string& path) {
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
    // Borrowed view into the ctx-owned tree; `ctx` keeps the tagged map alive.
    cbor_item_t* inner = cbor_helpers::tag_item_view(ctx.get());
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

std::optional<std::vector<uint8_t>> extract_protected_header_kid(
    const std::vector<uint8_t>& protected_bstr) {
    constexpr std::uint64_t kCoseHeaderLabelKid = 4;
    cbor_load_result load_result{};
    CborLoaded header(cbor_load(protected_bstr.data(), protected_bstr.size(), &load_result));
    if (load_result.error.code != CBOR_ERR_NONE || !header) {
        throw std::runtime_error(
            "ctx envelope: protected header is not valid CBOR (libcbor error code " +
            std::to_string(load_result.error.code) + ")");
    }
    if (!cbor_isa_map(header.get())) {
        throw std::runtime_error("ctx envelope: protected header is not a CBOR map");
    }
    cbor_item_t* value = find_value_for_key(header.get(), kCoseHeaderLabelKid);
    if (!value || !cbor_isa_bytestring(value) || cbor_bytestring_is_indefinite(value)) {
        return std::nullopt;
    }
    const auto* data = cbor_bytestring_handle(value);
    const auto length = cbor_bytestring_length(value);
    return std::vector<uint8_t>(data, data + length);
}

std::string cose_algorithm_name(std::int64_t alg) {
    switch (alg) {
        case -51: return "ESP384";
        case -35: return "ES384";
        default:  return "alg(" + std::to_string(alg) + ")";
    }
}

std::string protected_header_algorithm_name(const std::vector<uint8_t>& protected_bstr) {
    constexpr std::uint64_t kCoseHeaderLabelAlg = 1;

    cbor_load_result load_result{};
    CborLoaded header(cbor_load(protected_bstr.data(), protected_bstr.size(), &load_result));
    if (load_result.error.code != CBOR_ERR_NONE ||
        load_result.read != protected_bstr.size() ||
        !header || !cbor_isa_map(header.get())) {
        return "unknown";
    }

    cbor_item_t* value = find_value_for_key(header.get(), kCoseHeaderLabelAlg);
    if (!value) return "unknown";

    if (!cbor_isa_uint(value) && !cbor_isa_negint(value)) return "unknown";
    const std::uint64_t alg = cbor_get_int(value);

    if (alg > std::numeric_limits<std::int64_t>::max()) return "unknown";

    if (cbor_isa_negint(value)) {
        return cose_algorithm_name(-1 - static_cast<std::int64_t>(alg));
    }

    return cose_algorithm_name(static_cast<std::int64_t>(alg));
}

std::vector<uint8_t> compute_tbs(const std::vector<uint8_t>& protected_bstr,
                                 const std::vector<uint8_t>& payload_bstr) {
    using namespace cbor_helpers;
    auto arr = cbor_arr(4);
    arr_push(arr.get(), cbor_tstr("Signature1"));
    arr_push(arr.get(), cbor_bstr(protected_bstr));
    arr_push(arr.get(), cbor_bstr(std::span<const uint8_t>{}));   // external_aad
    arr_push(arr.get(), cbor_bstr(payload_bstr));
    return serialize(std::move(arr));
}

static std::vector<std::vector<uint8_t>> parse_x5chain_bstr(cbor_item_t* bstr_item) {
    if (!cbor_isa_bytestring(bstr_item) || cbor_bytestring_is_indefinite(bstr_item)) {
        throw std::runtime_error("ctx envelope x5chain is not a definite bstr");
    }
    const auto* data = cbor_bytestring_handle(bstr_item);
    const auto length = cbor_bytestring_length(bstr_item);
    const uint8_t* parse_ptr = data;
    X509Ptr cert{d2i_X509(nullptr, &parse_ptr, static_cast<long>(length))};
    if (!cert) {
        throw std::runtime_error("ctx envelope x5chain is not valid DER X.509");
    }
    if (parse_ptr != data + length) {
        throw std::runtime_error("ctx envelope x5chain has trailing bytes after DER X.509");
    }
    return {std::vector<uint8_t>(data, data + length)};
}

static std::vector<std::vector<uint8_t>> parse_x5chain_array(cbor_item_t* array_item) {
    if (!cbor_isa_array(array_item)) {
        throw std::runtime_error("ctx envelope x5chain is not a CBOR array");
    }
    const std::size_t cert_count = cbor_array_size(array_item);
    if (cert_count < 2) {
        throw std::runtime_error("ctx envelope x5chain array must contain at least 2 certificates (use bstr for a single cert)");
    }
    const std::span<cbor_item_t*> entries(cbor_array_handle(array_item), cert_count);
    std::vector<std::vector<uint8_t>> chain;
    chain.reserve(cert_count);
    for (cbor_item_t* entry : entries) {
        chain.push_back(std::move(parse_x5chain_bstr(entry).front()));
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
    // RFC 9360: a single-cert chain (the leaf only) is a bare bstr; a
    // multi-cert chain is an array of bstr.
    if (cbor_isa_bytestring(value)) {
        return CtxX5Chain{parse_x5chain_bstr(value), /*deferred=*/false, /*present=*/true};
    }
    return CtxX5Chain{parse_x5chain_array(value), /*deferred=*/false, /*present=*/true};
}

SigningKeyLocator extract_signing_key_locator(const CtxEnvelope& env) {
    SigningKeyLocator locator{};

    if (const std::optional<std::vector<uint8_t>> kid =
            extract_protected_header_kid(env.protected_bstr)) {
        locator.kidHex = bytes_to_hex(*kid);
    }

    const CtxX5Chain x5 = extract_x5chain(env.inner_map);
    if (!x5.present || x5.deferred || x5.chain.empty()) {
        locator.x5chainDeferred = true;
        return locator;
    }

    const std::vector<uint8_t>& leaf = x5.chain.front();
    const uint8_t* leaf_ptr = leaf.data();
    X509Ptr cert{d2i_X509(nullptr, &leaf_ptr, static_cast<long>(leaf.size()))};
    if (!cert) {
        throw std::runtime_error("ctx envelope x5chain leaf is not valid DER X.509");
    }
    locator.leafSubjectCn =
        shared::extract_x509_name_field(X509_get_subject_name(cert.get()), NID_commonName);
    if (const ASN1_OCTET_STRING* ski = X509_get0_subject_key_id(cert.get())) {
        const uint8_t* ski_data = ASN1_STRING_get0_data(ski);
        const auto ski_len = static_cast<std::size_t>(ASN1_STRING_length(ski));
        locator.leafSubjectKeyIdHex =
            bytes_to_hex(std::vector<uint8_t>(ski_data, ski_data + ski_len));
    }
    return locator;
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
    if (x5chain.size() == 1) {
        map_add(unprot.get(), cbor_u(33), cbor_bstr(x5chain.front()));
    } else if (!x5chain.empty()) {
        auto chain = cbor_arr(x5chain.size());
        for (const auto& der : x5chain) {
            arr_push(chain.get(), cbor_bstr(der));
        }
        map_add(unprot.get(), cbor_u(33), std::move(chain));
    }
    arr_push(sign1.get(), std::move(unprot));

    arr_push(sign1.get(), cbor_bstr(payload_bstr));
    arr_push(sign1.get(), cbor_bstr(raw_sig));
    // Wrap in the standard COSE_Sign1_Tagged form (#6.18, RFC 9052 section 2).
    return serialize(cbor_tag(constants::kCoseSign1Tag, std::move(sign1)));
}

namespace {

struct BioDeleter { void operator()(BIO* b) const noexcept { if (b) BIO_free_all(b); } };
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

// Heap buffer that keeps private-key bytes out of swap and cleanses them on
// release. mlock is best-effort: a failure does not abort the load.
class LockedBuffer {
public:
    explicit LockedBuffer(std::size_t size) : bytes_(size) {
        if (!bytes_.empty()) ::mlock(bytes_.data(), bytes_.size());
    }
    ~LockedBuffer() {
        if (!bytes_.empty()) {
            OPENSSL_cleanse(bytes_.data(), bytes_.size());
            ::munlock(bytes_.data(), bytes_.size());
        }
    }
    LockedBuffer(const LockedBuffer&) = delete;
    LockedBuffer& operator=(const LockedBuffer&) = delete;
    LockedBuffer(LockedBuffer&&) noexcept = default;
    LockedBuffer& operator=(LockedBuffer&&) noexcept = default;

    std::uint8_t* data() noexcept { return bytes_.data(); }
    std::size_t size() const noexcept { return bytes_.size(); }

private:
    std::vector<std::uint8_t> bytes_;
};

struct FdGuard {
    int fd;
    ~FdGuard() { if (fd >= 0) ::close(fd); }
};

LockedBuffer read_file_into_locked_buffer(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        throw std::runtime_error("cannot open private key file '" + path + "'");
    }
    const FdGuard fd_guard{fd};

    struct stat key_stat{};
    if (::fstat(fd, &key_stat) != 0) {
        throw std::runtime_error("cannot size private key file '" + path + "'");
    }
    if (!S_ISREG(key_stat.st_mode)) {
        throw std::runtime_error(
            "private key '" + path + "' is not a regular file");
    }
    if (key_stat.st_mode & (S_IRGRP | S_IROTH)) {
        throw std::runtime_error(
            "private key '" + path + "' is readable by group or other; restrict it "
            "with 'chmod 600' before signing");
    }
    constexpr off_t kMaxPrivateKeyBytes = off_t{1024} * 1024;
    if (key_stat.st_size < 0 || key_stat.st_size > kMaxPrivateKeyBytes) {
        throw std::runtime_error(
            "private key '" + path + "' is unexpectedly large; refusing to read "
            "more than 1 MiB");
    }

    LockedBuffer buffer(static_cast<std::size_t>(key_stat.st_size));
    std::size_t filled = 0;
    while (filled < buffer.size()) {
        const ssize_t n =
            ::read(fd, buffer.data() + filled, buffer.size() - filled);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("failed to read private key file '" + path + "'");
        }
        if (n == 0) break;
        filled += static_cast<std::size_t>(n);
    }
    if (filled != buffer.size()) {
        throw std::runtime_error("failed to read private key file '" + path + "'");
    }
    return buffer;
}

// Refuse any prompt for a passphrase so encrypted keys fail deterministically
// instead of triggering an interactive prompt mid-pipeline.
int refuse_pem_password(char*, int, int, void*) { return 0; }

// Peek the already-buffered PEM bytes to detect an encrypted key. Used only to
// upgrade the error message after a load failure, without re-reading the file.
bool looks_like_encrypted_pem(const std::uint8_t* data, std::size_t size) {
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    // Encrypted PEMs carry an "ENCRYPTED" token in the first few header lines.
    constexpr int kMaxPemHeaderLinesToScan = 7;
    std::size_t line_start = 0;
    for (int i = 0; i < kMaxPemHeaderLinesToScan && line_start < text.size(); ++i) {
        const std::size_t nl = text.find('\n', line_start);
        const std::string_view line = (nl == std::string_view::npos)
            ? text.substr(line_start)
            : text.substr(line_start, nl - line_start);
        if (line.find("ENCRYPTED") != std::string_view::npos) return true;
        if (nl == std::string_view::npos) break;
        line_start = nl + 1;
    }
    return false;
}

}  // namespace

EvpPkeyPtr load_ec_p384_private_key(const std::string& path) {
    LockedBuffer pem = read_file_into_locked_buffer(path);
    BioPtr bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    if (!bio) {
        throw std::runtime_error("cannot buffer private key file '" + path + "'");
    }
    EvpPkeyPtr pkey{PEM_read_bio_PrivateKey(bio.get(), nullptr,
                                            &refuse_pem_password, nullptr)};
    if (!pkey) {
        if (looks_like_encrypted_pem(pem.data(), pem.size())) {
            throw std::runtime_error(
                "private key '" + path + "' is encrypted; decrypt it first (e.g. "
                "`openssl pkey -in " + path + " -out " + path + ".dec`) or use the "
                "external-signer flow (derive-tbs + cat-sig)");
        }
        throw std::runtime_error(
            "failed to load PEM private key from '" + path + "' (not a valid PEM)");
    }
    if (!shared::is_ec_p384(pkey.get())) {
        throw std::runtime_error(
            "private key '" + path + "' is not an EC P-384 key (ES384 requires P-384)");
    }
    return pkey;
}

std::optional<std::string> subject_common_name(const std::vector<uint8_t>& cert_der) {
    const uint8_t* p = cert_der.data();
    X509Ptr cert{d2i_X509(nullptr, &p, static_cast<long>(cert_der.size()))};
    if (!cert) return std::nullopt;
    return shared::extract_x509_name_field(X509_get_subject_name(cert.get()), NID_commonName);
}

std::vector<uint8_t> cose_key_thumbprint_sha384(EVP_PKEY* pkey) {
    if (!pkey) {
        throw std::runtime_error("cose_key_thumbprint: null EVP_PKEY");
    }
    if (!shared::is_ec_p384(pkey)) {
        throw std::runtime_error("COSE Key Thumbprint requires an EC P-384 key (ES384)");
    }

    BIGNUM* x_raw = nullptr;
    BIGNUM* y_raw = nullptr;
    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x_raw) != 1 ||
        EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y_raw) != 1) {
        BN_free(x_raw);
        BN_free(y_raw);
        throw std::runtime_error("COSE Key Thumbprint: cannot read EC public coordinates");
    }
    const BnPtr x{x_raw};
    const BnPtr y{y_raw};

    // P-384 field elements are always kCoordBytes wide; BN_bn2binpad left-pads.
    constexpr std::size_t kCoordBytes = kEs384HalfSize;
    constexpr int kCoordBytesInt = static_cast<int>(kCoordBytes);
    std::array<uint8_t, kCoordBytes> x_bin{};
    std::array<uint8_t, kCoordBytes> y_bin{};
    if (BN_bn2binpad(x.get(), x_bin.data(), kCoordBytesInt) != kCoordBytesInt ||
        BN_bn2binpad(y.get(), y_bin.data(), kCoordBytesInt) != kCoordBytesInt) {
        throw std::runtime_error("COSE Key Thumbprint: EC coordinate encoding failed");
    }

    // Fixed CBOR framing of a deterministically-encoded EC2/P-384 COSE_Key
    // (RFC 9679); only the X and Y coordinates vary between keys.
    constexpr std::array<uint8_t, 8> kCoseKeyHeader{
        0xA4, 0x01, 0x02, 0x20, 0x02, 0x21, 0x58, 0x30};
    constexpr std::array<uint8_t, 3> kCoordYHeader{0x22, 0x58, 0x30};

    std::vector<uint8_t> to_hash;
    to_hash.reserve(kCoseKeyHeader.size() + kCoordBytes +
                    kCoordYHeader.size() + kCoordBytes);
    to_hash.insert(to_hash.end(), kCoseKeyHeader.begin(), kCoseKeyHeader.end());
    to_hash.insert(to_hash.end(), x_bin.begin(), x_bin.end());
    to_hash.insert(to_hash.end(), kCoordYHeader.begin(), kCoordYHeader.end());
    to_hash.insert(to_hash.end(), y_bin.begin(), y_bin.end());

    constexpr std::size_t kSha384DigestSize = 48;
    std::vector<uint8_t> digest(kSha384DigestSize);
    std::size_t out_len = digest.size();
    if (EVP_Q_digest(nullptr, "SHA384", nullptr, to_hash.data(), to_hash.size(),
                     digest.data(), &out_len) != 1 || out_len != kSha384DigestSize) {
        throw std::runtime_error("COSE Key Thumbprint: SHA-384 digest failed");
    }
    return digest;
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

}  // namespace intel::dcap::poe::gen
