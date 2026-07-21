/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/trust_verifier.h"

#include "openssl_utils.h"
#include "utils.h"
#include "logging.h"

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <ctime>
#include <filesystem>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

namespace {

[[nodiscard]] std::string canonicalize_fingerprint(const std::string& input) {
    std::string canonical;
    for (char c : input) {
        if (c != ':' && c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            canonical.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
    }
    return canonical;
}

// Returns true if any bytes remain on `bio` that are not whitespace. Used to reject trust
// anchor files that contain more than one PEM-encoded certificate or trailing garbage.
[[nodiscard]] bool has_trailing_non_whitespace(BIO* bio) {
    char buf[256];
    int read = 0;
    while ((read = BIO_read(bio, buf, sizeof(buf))) != 0) {
        if (read < 0) {
            throw std::runtime_error("Failed to read remaining bytes from trust anchor certificate file");
        }
        for (int i = 0; i < read; ++i) {
            if (std::isspace(static_cast<unsigned char>(buf[i])) == 0) {
                return true;
            }
        }
    }
    return false;
}

[[nodiscard]] std::string get_cert_sha256_fingerprint(X509* cert) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    if (X509_digest(cert, EVP_sha256(), md, &md_len) != 1) {
        throw std::runtime_error("Failed to compute SHA-256 fingerprint of certificate");
    }
    return shared::bytes_to_hex(std::span<const std::byte>(reinterpret_cast<const std::byte*>(md), md_len), true);
}

// Parses a "CAdir" trust anchor directory by reading every regular file. Non-regular
// entries (subdirectories, sockets, etc.) are ignored; every regular file must contain
// exactly one valid PEM-encoded certificate, or the whole anchor is rejected.
void load_ca_directory(X509_STORE* store, const std::string& dir_path) {
    std::size_t certs_added = 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir_path)) {
        if (!entry.is_regular_file()) {
            continue;
        }

        const std::string file_path = entry.path().string();
        shared::BIOPtr file_bio(BIO_new_file(file_path.c_str(), "rb"));
        if (!file_bio) {
            throw std::runtime_error("Failed to open trust anchor certificate file: " + file_path);
        }

        shared::X509Ptr cert(PEM_read_bio_X509(file_bio.get(), nullptr, nullptr, nullptr));
        if (!cert) {
            throw std::runtime_error("Trust anchor directory file is not a valid PEM certificate: " + file_path);
        }

        if (has_trailing_non_whitespace(file_bio.get())) {
            throw std::runtime_error(
                "Trust anchor directory file must contain exactly one certificate, found trailing data: " +
                file_path);
        }

        if (X509_STORE_add_cert(store, cert.get()) != 1) {
            throw std::runtime_error("Failed to add certificate to trust store from file: " + file_path);
        }
        ++certs_added;
    }

    if (certs_added == 0) {
        throw std::runtime_error("Trust anchor directory contains no certificates: " + dir_path);
    }
}

}  // namespace

void verify_trust_anchor(const std::string& pem_chain, const std::string& anchor_str, std::time_t verification_time) {
    poe_debug("verify_trust_anchor: verifying PEM chain against trust anchor '{}'", anchor_str);

    std::vector<shared::X509Ptr> chain;
    shared::BIOPtr bio(BIO_new_mem_buf(pem_chain.data(), static_cast<int>(pem_chain.size())));
    if (!bio) {
        throw std::runtime_error("Failed to create memory BIO for certificate chain");
    }
    while (true) {
        X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
        if (!cert) {
            break;
        }
        chain.emplace_back(cert);
    }

    if (chain.empty()) {
        throw std::runtime_error("Parsed 0 certificates from PEM chain");
    }

    poe_debug("verify_trust_anchor: parsed " + std::to_string(chain.size()) + " certificates from PEM chain");

    std::error_code ec;
    const bool anchor_exists = std::filesystem::exists(anchor_str, ec);
    if (!anchor_exists) {
        const std::string canonical = canonicalize_fingerprint(anchor_str);
        if (canonical.length() == 64 &&
            std::all_of(canonical.begin(), canonical.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) {
            const std::string root_fp = get_cert_sha256_fingerprint(chain.back().get());
            poe_debug("verify_trust_anchor: matching SHA256 fingerprints. Root={} vs Anchor={}", root_fp, canonical);
            if (root_fp != canonical) {
                throw std::runtime_error("Root certificate fingerprint mismatch: " + root_fp + " vs " + canonical);
            }
            return;
        }
    }

    shared::X509StorePtr store(X509_STORE_new());
    if (!store) {
        throw std::runtime_error("Failed to create X509 store");
    }

    const bool is_dir = std::filesystem::is_directory(anchor_str, ec);
    if (is_dir) {
        load_ca_directory(store.get(), anchor_str);
    } else if (X509_STORE_load_locations(store.get(), anchor_str.c_str(), nullptr) != 1) {
        throw std::runtime_error("Failed to load trust anchor from location: " + anchor_str);
    }

    shared::X509StoreCtxPtr ctx(X509_STORE_CTX_new());
    if (!ctx) {
        throw std::runtime_error("Failed to create X509 store context");
    }

    shared::X509StackPtr untrusted(sk_X509_new_null());
    if (!untrusted) {
        throw std::runtime_error("Failed to allocate untrusted certificate stack");
    }
    for (std::size_t i = 1; i < chain.size(); ++i) {
        if (sk_X509_push(untrusted.get(), chain[i].get()) <= 0) {
            throw std::runtime_error("Failed to add certificate to untrusted stack");
        }
    }

    if (X509_STORE_CTX_init(ctx.get(), store.get(), chain[0].get(), untrusted.get()) != 1) {
        throw std::runtime_error("Failed to initialize X509 store context");
    }

    X509_STORE_CTX_set_time(ctx.get(), 0, verification_time);

    poe_debug("verify_trust_anchor: invoking OpenSSL X509_verify_cert...");
    const int res = X509_verify_cert(ctx.get());
    int err       = X509_STORE_CTX_get_error(ctx.get());
    poe_debug("verify_trust_anchor: X509_verify_cert returned code={}, error={}", res, err);
    if (res != 1) {
        const char* err_str = X509_verify_cert_error_string(err);
        throw std::runtime_error(std::string("Certificate chain verification failed: ") +
                                 (err_str ? err_str : "unknown error"));
    }
}

}  // namespace intel::dcap::poe::eval
