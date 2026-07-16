/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cert_chain.h"

#include "inc/constants.h"

#include "openssl_utils.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <ctime>
#include <time.h>     // timegm (POSIX, not in <ctime>)
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>

namespace intel::dcap::poe::gen {

namespace {

namespace shared = intel::dcap::poe::shared;

template <typename T, void (*Free)(T*)>
struct OsslDeleter {
    void operator()(T* p) const noexcept { if (p) Free(p); }
};

using BioPtr  = std::unique_ptr<BIO,      OsslDeleter<BIO,      BIO_free_all>>;
using X509Ptr = std::unique_ptr<X509,     OsslDeleter<X509,     X509_free>>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, OsslDeleter<EVP_PKEY, EVP_PKEY_free>>;

[[noreturn]] void throw_with_path(const std::string& what,
                                  const std::string& path) {
    throw std::runtime_error("[ERROR]: " + what + " '" + path + "'");
}

std::vector<uint8_t> cert_to_der(X509* cert, const std::string& path) {
    const int len = i2d_X509(cert, nullptr);
    if (len <= 0) {
        throw_with_path("failed to DER-encode certificate from", path);
    }
    std::vector<uint8_t> der(static_cast<size_t>(len));
    uint8_t* p = der.data();
    if (i2d_X509(cert, &p) != len) {
        throw_with_path("DER encoding length mismatch for certificate in", path);
    }
    return der;
}

}  // namespace

CertChain load_cert_chain_pem(const std::string& bundle_path) {
    BioPtr bio{BIO_new_file(bundle_path.c_str(), "r")};
    if (!bio) {
        throw_with_path("cannot open cert chain file", bundle_path);
    }

    std::vector<X509Ptr> certs;
    while (true) {
        X509Ptr cert{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
        if (!cert) {
            // End-of-file marker: PEM_R_NO_START_LINE. Any other error means
            // the file has trailing garbage after a valid cert sequence.
            const unsigned long err = ERR_peek_last_error();
            if (ERR_GET_LIB(err) == ERR_LIB_PEM &&
                ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
                ERR_clear_error();
                break;
            }
            throw_with_path("malformed PEM in cert chain", bundle_path);
        }
        certs.push_back(std::move(cert));
    }

    if (certs.empty()) {
        throw_with_path("cert chain contains no certificates:", bundle_path);
    }

    // Validate leaf-to-root order: issuer(i) == subject(i+1).
    for (size_t i = 0; i + 1 < certs.size(); ++i) {
        X509_NAME* issuer = X509_get_issuer_name(certs[i].get());
        X509_NAME* next   = X509_get_subject_name(certs[i + 1].get());
        if (issuer == nullptr || next == nullptr ||
            X509_NAME_cmp(issuer, next) != 0) {
            throw_with_path(
                "cert chain is not in leaf-to-root order at position " +
                    std::to_string(i) +
                    " (issuer of cert " + std::to_string(i) +
                    " does not match subject of cert " +
                    std::to_string(i + 1) + ") in",
                bundle_path);
        }
    }

    CertChain out;
    out.der.reserve(certs.size());
    for (const auto& cert : certs) {
        auto der = cert_to_der(cert.get(), bundle_path);
        // Drop DER-equal duplicates, preserving order.
        const bool is_duplicate = std::any_of(
            out.der.begin(), out.der.end(),
            [&der](const std::vector<uint8_t>& existing) {
                return existing == der;
            });
        if (!is_duplicate) {
            out.der.push_back(std::move(der));
        }
    }
    return out;
}

void assert_leaf_supports_es384(const CertChain& chain,
                                const std::string& source_path) {
    if (chain.der.empty()) {
        throw_with_path("cannot check leaf curve: empty chain from", source_path);
    }

    const uint8_t* p = chain.der.front().data();
    X509Ptr leaf{d2i_X509(nullptr, &p, static_cast<long>(chain.der.front().size()))};
    if (!leaf) {
        throw_with_path("failed to re-parse leaf certificate from", source_path);
    }

    PkeyPtr pub{X509_get_pubkey(leaf.get())};
    if (!pub) {
        throw_with_path("failed to extract leaf public key from", source_path);
    }

    if (EVP_PKEY_base_id(pub.get()) != EVP_PKEY_EC) {
        throw_with_path(
            "leaf certificate is not EC (ES384 requires P-384) in", source_path);
    }

    char group_name[80] = {0};
    size_t group_name_len = 0;
    if (EVP_PKEY_get_group_name(pub.get(), group_name, sizeof(group_name),
                                &group_name_len) != 1) {
        throw_with_path("failed to read EC group name from leaf in", source_path);
    }

    // Compare by NID since OpenSSL may return the short OBJ name
    // ("secp384r1") or the friendly name ("P-384") depending on version.
    const std::string actual(group_name, group_name_len);
    const int nid = OBJ_sn2nid(actual.c_str());
    if (nid != NID_secp384r1) {
        throw_with_path(
            "leaf certificate uses curve '" + actual +
                "' (P-256 / other); ES384 requires P-384 (secp384r1) in",
            source_path);
    }
}

void assert_x5chain_size_within_cap(const CertChain& chain,
                                    const std::string& source_path) {

    std::size_t total = 0;
    for (const auto& der : chain.der) {
        if (der.size() > constants::kMaxX5ChainEncodedBytes - total) {
            throw_with_path(
                "encoded x5chain exceeds the " +
                    std::to_string(constants::kMaxX5ChainEncodedBytes) +
                    " B cap from",
                source_path);
        }
        total += der.size();
    }
}

void strip_self_signed_root(CertChain& chain, const std::string& source_path) {
    // A single-cert chain is left as-is so callers cannot end up with an
    // empty x5chain after asking to strip the root.
    if (chain.der.size() < 2) {
        return;
    }

    const auto& tail_der = chain.der.back();
    const uint8_t* tail_bytes = tail_der.data();
    X509Ptr tail_cert{
        d2i_X509(nullptr, &tail_bytes, static_cast<long>(tail_der.size()))};
    if (!tail_cert) {
        throw_with_path(
            "failed to re-parse tail certificate while stripping root in",
            source_path);
    }

    const bool tail_is_self_signed =
        X509_NAME_cmp(X509_get_issuer_name(tail_cert.get()),
                      X509_get_subject_name(tail_cert.get())) == 0;
    if (tail_is_self_signed) {
        chain.der.pop_back();
    }
}

namespace {

bool asn1_time_to_time_t(const ASN1_TIME* t, std::time_t& out) {
    if (t == nullptr) return false;
    struct tm tm_utc{};
    if (ASN1_TIME_to_tm(t, &tm_utc) != 1) return false;
    out = timegm(&tm_utc);
    return out != static_cast<std::time_t>(-1);
}

X509Ptr parse_der(const std::vector<uint8_t>& der, const std::string& source_path) {
    const uint8_t* p = der.data();
    X509Ptr cert{d2i_X509(nullptr, &p, static_cast<long>(der.size()))};
    if (!cert) {
        throw_with_path("failed to re-parse certificate from", source_path);
    }
    return cert;
}

std::string subject_cn_or_unknown(X509* cert) {
    auto cn = shared::extract_x509_name_field(X509_get_subject_name(cert),
                                      NID_commonName);
    return cn.value_or("<no CN>");
}

// True when both DER certificates carry the same public key.
bool leaf_public_keys_equal(const std::vector<uint8_t>& a_der,
                            const std::vector<uint8_t>& b_der) {
    X509Ptr a = parse_der(a_der, "ctx x5chain leaf");
    X509Ptr b = parse_der(b_der, "supplied x5chain leaf");
    PkeyPtr ka{X509_get_pubkey(a.get())};
    if (!ka) {
        throw_with_path("failed to extract leaf public key from", "ctx x5chain leaf");
    }
    PkeyPtr kb{X509_get_pubkey(b.get())};
    if (!kb) {
        throw_with_path("failed to extract leaf public key from", "supplied x5chain leaf");
    }
    return EVP_PKEY_eq(ka.get(), kb.get()) == 1;
}

}  // namespace

ChainValidityWindow compute_chain_validity_window(
    const CertChain& chain, const std::string& source_path) {

    if (chain.der.empty()) {
        throw_with_path("cannot compute chain validity: empty chain from",
                        source_path);
    }

    ChainValidityWindow win;
    win.notBefore = std::numeric_limits<std::time_t>::min();
    win.notAfter  = std::numeric_limits<std::time_t>::max();

    for (const auto& der : chain.der) {
        X509Ptr cert = parse_der(der, source_path);
        std::time_t nb = 0;
        std::time_t na = 0;
        if (!asn1_time_to_time_t(X509_get0_notBefore(cert.get()), nb)) {
            throw_with_path("failed to parse notBefore of cert in", source_path);
        }
        if (!asn1_time_to_time_t(X509_get0_notAfter(cert.get()), na)) {
            throw_with_path("failed to parse notAfter of cert in", source_path);
        }
        if (nb > win.notBefore) {
            win.notBefore = nb;
            win.limitingNotBeforeSubject = subject_cn_or_unknown(cert.get());
        }
        if (na < win.notAfter) {
            win.notAfter = na;
            win.limitingNotAfterSubject = subject_cn_or_unknown(cert.get());
        }
    }
    return win;
}

std::optional<std::string> extract_leaf_common_name(
    const CertChain& chain, const std::string& source_path) {

    if (chain.der.empty()) {
        return std::nullopt;
    }
    X509Ptr leaf = parse_der(chain.der.front(), source_path);
    return shared::extract_x509_name_field(X509_get_subject_name(leaf.get()),
                                   NID_commonName);
}

CertChain resolve_shipping_chain(
    const std::vector<std::vector<uint8_t>>& embedded_chain,
    bool ctx_deferred,
    const std::string& x5chain_path,
    const std::string& command_name) {

    // No --x5chain: ship the embedded chain, or fail closed if there is none.
    if (x5chain_path.empty()) {
        if (embedded_chain.empty()) {
            const std::string why = ctx_deferred
                ? "this ctx envelope was built with 'generate --pubkey' (x5chain "
                  "deferred)"
                : "this ctx envelope carries no embedded x5chain";
            throw std::runtime_error(
                "'" + command_name + "' needs a signer certificate chain: " +
                why + "; supply it now with '--x5chain <pem-bundle>'");
        }
        CertChain embedded;
        embedded.der = embedded_chain;
        return embedded;
    }

    // Refuse to attach a chain to a ctx that omitted key 5 entirely; only a ctx
    // that embeds an x5chain or carries the deferred marker may be signed.
    if (embedded_chain.empty() && !ctx_deferred) {
        throw std::runtime_error(
            "'" + command_name + "' cannot apply --x5chain because the ctx "
            "envelope has no x5chain (key 5) and is not marked deferred; "
            "regenerate the ctx envelope");
    }

    CertChain supplied = load_cert_chain_pem(x5chain_path);
    assert_leaf_supports_es384(supplied, x5chain_path);
    assert_x5chain_size_within_cap(supplied, x5chain_path);

    // The supplied chain replaces the embedded one, but the signature is bound
    // to the embedded leaf key, so the leaves must match (warn on any other diff).
    if (!embedded_chain.empty()) {
        if (!leaf_public_keys_equal(embedded_chain.front(), supplied.der.front())) {
            throw std::runtime_error(
                "--x5chain leaf public key does not match the leaf frozen in "
                "the ctx envelope; the signature is bound to the embedded leaf — "
                "supply the matching chain or re-run 'generate'");
        }
        if (supplied.der != embedded_chain) {
            std::cerr << "[WARN] --x5chain differs from the chain embedded in the ctx "
                         "envelope (same leaf key); embedding the supplied chain\n";
        }
    }
    return supplied;
}

}  // namespace intel::dcap::poe::gen
