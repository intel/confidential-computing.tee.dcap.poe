/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "openssl_chain.h"

#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <limits>
#include <string_view>
#include <utility>

namespace intel::dcap::poe::shared {

namespace {

[[noreturn]] void throw_verification_failure(std::string_view context, const DecodedOpenSslErrors& errors) {
    std::string diagnostic{context};

    if (!errors.text.empty()) {
        diagnostic += ": " + errors.text;
    }

    throw ChainVerificationError(std::move(diagnostic));
}

[[noreturn]] void throw_chain_verification_error(std::string_view context) {
    const auto errors = decode_openssl_errors();
    throw_verification_failure(context, errors);
}

[[nodiscard]] X509ChainVerificationResult path_verification_failure(const int error,
                                                                    const DecodedOpenSslErrors& errors) {
    std::string message     = "X509_verify_cert failed with error code " + std::to_string(error);
    const char* description = X509_verify_cert_error_string(error);
    if (description && *description) {
        message += ": ";
        message += description;
    }
    if (!errors.text.empty()) {
        message += ": ";
        message += errors.text;
    }
    return {.valid = false, .message = std::move(message)};
}

// Extraction helpers retain d2i_X509's historical prefix-parsing behavior;
// parse_x509_der in openssl_utils is the strict full-consumption API.
[[nodiscard]] X509Ptr parse_x509_der_prefix(const std::span<const std::byte> der) {
    if (der.empty() || der.size() > static_cast<std::size_t>(std::numeric_limits<long>::max())) {
        return {};
    }

    const auto* cursor = reinterpret_cast<const unsigned char*>(der.data());
    return X509Ptr{d2i_X509(nullptr, &cursor, static_cast<long>(der.size()))};
}

}  // namespace

ChainVerificationError::ChainVerificationError(std::string diagnostic)
    : std::runtime_error(diagnostic), diagnostic_(std::move(diagnostic)) {}

const char* ChainVerificationError::what() const noexcept {
    return diagnostic_.c_str();
}

X509ChainVerificationResult verify_x509_chain_edges(const std::span<const X509Ptr> chain) {
    ERR_clear_error();

    if (!chain.empty() && chain.data() == nullptr) {
        throw_chain_verification_error("X.509 chain-edge validation setup failed");
    }
    for (const auto& certificate : chain) {
        if (!certificate) {
            throw_chain_verification_error("X.509 chain-edge validation setup failed");
        }
    }

    for (std::size_t index = 0; index + 1U < chain.size(); ++index) {
        const X509_NAME* issuer  = X509_get_issuer_name(chain[index].get());
        const X509_NAME* subject = X509_get_subject_name(chain[index + 1U].get());
        if (!issuer || !subject || X509_NAME_cmp(issuer, subject) != 0) {
            return {};
        }

        ERR_clear_error();
        EVPKeyPtr issuer_key{X509_get_pubkey(chain[index + 1U].get())};
        const auto key_errors = decode_openssl_errors();
        if (!issuer_key) {
            if (key_errors.allocation_failure) {
                throw_verification_failure("X.509 chain-edge validation allocation failed", key_errors);
            }
            return {};
        }

        ERR_clear_error();
        const int verification_result  = X509_verify(chain[index].get(), issuer_key.get());
        const auto verification_errors = decode_openssl_errors();
        if (verification_errors.allocation_failure) {
            throw_verification_failure("X.509 chain-edge validation allocation failed", verification_errors);
        }
        if (verification_result != 1) {
            return {};
        }
    }

    return {.valid = true, .message = std::nullopt};
}

X509ChainVerificationResult verify_x509_chain(const std::span<const X509Ptr> chain, X509_STORE* trusted_store,
                                              const X509ChainVerificationOptions& options) {
    ERR_clear_error();

    if (!trusted_store || chain.empty() || (chain.data() == nullptr && !chain.empty())) {
        throw_chain_verification_error("X.509 chain verification setup failed");
    }
    for (const auto& certificate : chain) {
        if (!certificate) {
            throw_chain_verification_error("X.509 chain verification setup failed");
        }
    }
    if (options.validate_chain_edges && !verify_x509_chain_edges(chain).valid) {
        return {};
    }

    X509StackPtr untrusted{sk_X509_new_null()};
    if (!untrusted) {
        throw_chain_verification_error("X.509 chain verification allocation failed");
    }
    for (std::size_t index = 1; index < chain.size(); ++index) {
        if (sk_X509_push(untrusted.get(), chain[index].get()) <= 0) {
            throw_chain_verification_error("X.509 chain verification setup failed");
        }
    }

    X509StoreCtxPtr context{X509_STORE_CTX_new()};
    if (!context) {
        throw_chain_verification_error("X.509 chain verification context allocation failed");
    }
    if (X509_STORE_CTX_init(context.get(), trusted_store, chain.front().get(), untrusted.get()) != 1) {
        throw_chain_verification_error("X.509 chain verification context setup failed");
    }

    X509_VERIFY_PARAM* parameters = X509_STORE_CTX_get0_param(context.get());
    if (!parameters) {
        throw_chain_verification_error("X.509 chain verification parameter setup failed");
    }

    constexpr unsigned long CONTROLLED_FLAGS =
        X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_NO_CHECK_TIME | X509_V_FLAG_USE_CHECK_TIME;
    if (X509_VERIFY_PARAM_clear_flags(parameters, CONTROLLED_FLAGS) != 1) {
        throw_chain_verification_error("X.509 chain verification parameter setup failed");
    }

    if (options.allow_partial_chain && X509_VERIFY_PARAM_set_flags(parameters, X509_V_FLAG_PARTIAL_CHAIN) != 1) {
        throw_chain_verification_error("X.509 chain partial-verification configuration failed");
    }
    if (options.verification_time) {
        X509_STORE_CTX_set_time(context.get(), 0, *options.verification_time);
    } else if (X509_VERIFY_PARAM_set_flags(parameters, X509_V_FLAG_NO_CHECK_TIME) != 1) {
        throw_chain_verification_error("X.509 chain time-verification configuration failed");
    }

    ERR_clear_error();
    const int result  = X509_verify_cert(context.get());
    const int error   = X509_STORE_CTX_get_error(context.get());
    const auto errors = decode_openssl_errors();

    if (error == X509_V_ERR_OUT_OF_MEM || errors.allocation_failure) {
        throw_verification_failure("X.509 chain verification allocation failed", errors);
    }
    if (result == 1) {
        return {.valid = true, .message = std::nullopt};
    }
    return path_verification_failure(error, errors);
}

X509ChainVerificationResult verify_x509_chain(const std::span<const X509Ptr> chain,
                                              const std::span<const X509Ptr> trusted,
                                              const X509ChainVerificationOptions& options) {
    ERR_clear_error();

    if (!trusted.empty() && trusted.data() == nullptr) {
        throw_chain_verification_error("X.509 trust-anchor setup failed");
    }

    for (const auto& certificate : trusted) {
        if (!certificate) {
            throw_chain_verification_error("X.509 trust-anchor setup failed");
        }
    }

    X509StorePtr trust_store{X509_STORE_new()};
    if (!trust_store) {
        throw_chain_verification_error("X.509 trust-store allocation failed");
    }

    for (const auto& certificate : trusted) {
        if (X509_STORE_add_cert(trust_store.get(), certificate.get()) != 1) {
            throw_chain_verification_error("X.509 trust-store certificate addition failed");
        }
    }

    return verify_x509_chain(chain, trust_store.get(), options);
}

std::optional<std::string> extract_leaf_cn(const std::vector<std::vector<std::byte>>& x5chain) {
    if (x5chain.empty()) {
        throw std::runtime_error("extract_leaf_cn: x5chain has no leaf certificate to inspect");
    }

    const auto& leaf_der_bytes = x5chain[0];
    if (leaf_der_bytes.empty()) {
        throw std::runtime_error("extract_leaf_cn: leaf certificate entry is empty");
    }

    X509Ptr leaf_der_ptr = parse_x509_der_prefix(leaf_der_bytes);
    if (!leaf_der_ptr) {
        throw std::runtime_error("extract_leaf_cn: leaf certificate failed to parse as DER-encoded X.509");
    }

    X509_NAME* subj = X509_get_subject_name(leaf_der_ptr.get());
    return extract_x509_name_field(subj, NID_commonName);
}

std::vector<std::optional<std::string>> extract_subjects(const std::vector<std::vector<std::byte>>& x5chain) {
    std::vector<std::optional<std::string>> subjects;

    for (const auto& der_bytes : x5chain) {
        if (der_bytes.empty()) {
            subjects.emplace_back();
            continue;
        }

        X509Ptr der_ptr = parse_x509_der_prefix(der_bytes);
        if (!der_ptr) {
            subjects.emplace_back();
            continue;
        }

        BIOPtr bio(BIO_new(BIO_s_mem()));
        if (!bio || X509_NAME_print_ex(bio.get(), X509_get_subject_name(der_ptr.get()), 0, XN_FLAG_ONELINE) <= 0) {
            subjects.emplace_back();
            continue;
        }

        char* buf          = nullptr;
        const long buf_len = BIO_get_mem_data(bio.get(), &buf);
        if (buf_len <= 0 || buf == nullptr) {
            subjects.emplace_back();
            continue;
        }
        subjects.emplace_back(std::string(buf, static_cast<std::size_t>(buf_len)));
    }

    return subjects;
}

}  // namespace intel::dcap::poe::shared
