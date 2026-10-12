/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/source_authenticity_verifier.h"

#include "constants.h"
#include "cose_utils.h"
#include "file_utils.h"
#include "openssl_chain.h"
#include "openssl_utils.h"
#include "rfc3339.h"
#include "utils.h"
#include "format.h"

#include <openssl/err.h>
#include <openssl/objects.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

[[noreturn]] void throw_input_error(std::string diagnostic) {
    throw SourceAuthenticityError{ExitCode::Input, std::move(diagnostic)};
}

[[noreturn]] void throw_internal_error(std::string diagnostic) {
    throw SourceAuthenticityError{ExitCode::Internal, std::move(diagnostic)};
}

[[nodiscard]] std::string openssl_error(std::string_view diagnostic, const shared::DecodedOpenSslErrors& errors) {
    if (errors.text.empty()) {
        return std::string{diagnostic};
    }
    return shared::format("{}: {}", diagnostic, errors.text);
}

shared::DecodedOpenSslErrors throw_on_openssl_allocation_error(std::string_view diagnostic) {
    auto errors = shared::decode_openssl_errors();
    if (errors.allocation_failure) {
        throw_internal_error(openssl_error(diagnostic, errors));
    }
    return errors;
}

[[nodiscard]] std::vector<std::byte> decode_signature_hex(std::string_view encoded) {
    constexpr std::size_t kRawSignatureBytes   = 96U;
    constexpr std::size_t kRawSignatureHexSize = 2U * kRawSignatureBytes;

    if (encoded.size() != kRawSignatureHexSize) throw_input_error("PCM source signature is not 96-byte hexadecimal");

    auto hex_value = shared::decode_hex(encoded);
    if (!hex_value.has_value()) throw_input_error("PCM source signature is not 96-byte hexadecimal");

    return std::move(*hex_value);
}

void validate_inline_chain_size(const std::vector<std::string>& chain) {
    constexpr auto cap = constants::kMaxX5ChainEncodedBytes;
    const auto throw_size_error = [] {
        throw_input_error(shared::format("PCM source certificate chain exceeds the {} B DER cap",
                                         constants::kMaxX5ChainEncodedBytes));
    };

    std::size_t total = 0;
    for (const auto& encoded : chain) {
        // Count three DER bytes per Base64 quantum.
        const std::size_t decoded_size = (encoded.size() / 4U) * 3U;
        if (decoded_size > cap - total) {
            throw_size_error();
        }
        total += decoded_size;
    }
}

[[nodiscard]] shared::X509Ptr parse_der_certificate(const std::vector<std::byte>& der) {
    ERR_clear_error();
    shared::X509Ptr certificate = shared::parse_x509_der(der);
    const auto errors           = throw_on_openssl_allocation_error("PCM source certificate parsing failed internally");
    if (!certificate) {
        throw_input_error(openssl_error("PCM source certificate has invalid DER", errors));
    }
    return certificate;
}

[[nodiscard]] std::vector<shared::X509Ptr> parse_anchor_certificates(std::string_view pem) {
    ERR_clear_error();
    auto certificates = shared::parse_x509_pem_bundle(pem);
    const auto errors = throw_on_openssl_allocation_error("PCM source trust-anchor PEM parsing failed internally");
    if (!certificates) {
        throw_input_error(openssl_error("PCM source trust anchor contains a malformed PEM certificate", errors));
    }
    return std::move(*certificates);
}

[[nodiscard]] std::vector<shared::X509Ptr> load_anchor_certificates(const std::filesystem::path& anchor_path) {
    constexpr std::size_t kTrustAnchorMaxBytes = 20U * 1024U * 1024U;

    std::string pem;
    try {
        pem = shared::read_file<std::string>(anchor_path, kTrustAnchorMaxBytes, /*not_empty=*/true);
    } catch (const std::runtime_error& error) {
        throw_input_error(shared::format("PCM source trust anchor could not be read: {}", error.what()));
    }
    return parse_anchor_certificates(pem);
}

[[nodiscard]] bool certificate_is_valid_at_time(const shared::X509Ptr& certificate,
                                                const std::chrono::system_clock::time_point time) {
    const auto validity_window = shared::extract_x509_validity_window(certificate.get());
    return validity_window && shared::is_time_within_x509_validity_window(*validity_window, time);
}

void validate_chain_to_anchors(const std::vector<shared::X509Ptr>& certificates, std::vector<shared::X509Ptr> anchors,
                               const std::filesystem::path& anchor_path,
                               const std::chrono::system_clock::time_point time) {
    std::vector<shared::X509Ptr> valid_anchors;
    valid_anchors.reserve(anchors.size());
    for (auto& anchor : anchors) {
        if (certificate_is_valid_at_time(anchor, time)) {
            valid_anchors.push_back(std::move(anchor));
        }
    }

    const shared::X509ChainVerificationOptions options{
        .verification_time    = std::nullopt,
        .allow_partial_chain  = true,
        .validate_chain_edges = true,
    };

    try {
        const auto result = shared::verify_x509_chain(certificates, valid_anchors, options);
        if (result.valid) return;
    } catch (const shared::ChainVerificationError&) {
        throw_internal_error("PCM source certificate chain validation failed internally");
    }

    throw_input_error(shared::format(
        "PCM source certificate chain could not be validated to the supplied trust anchor '{}'", anchor_path.string()));
}

[[nodiscard]] std::string certificate_to_pem(const shared::X509Ptr& certificate) {
    ERR_clear_error();
    const auto pem = shared::serialize_x509_pem(certificate.get());
    throw_on_openssl_allocation_error("PCM source certificate serialization failed internally");
    if (!pem) {
        throw_internal_error("PCM source certificate could not be serialized as PEM");
    }
    return *pem;
}

void validate_pcm_validity(const ParsedPcm& pcm, const std::chrono::system_clock::time_point time) {
    if (pcm.issue_date > pcm.next_update) {
        throw_input_error("PCM source validity window is reversed");
    }

    const auto format_validity_error = [&pcm, time](const std::string_view message) {
        return shared::format("{} (evaluation time: {}, issueDate: {}, nextUpdate: {})", message,
                              shared::format_rfc3339(time), shared::format_rfc3339(pcm.issue_date),
                              shared::format_rfc3339(pcm.next_update));
    };

    if (time < pcm.issue_date) {
        throw_input_error(format_validity_error("PCM source is not yet valid at the supplied time"));
    }
    if (time > pcm.next_update) {
        throw_input_error(format_validity_error("PCM source validity has expired at the supplied time"));
    }
}

void validate_certificate_times(const std::vector<shared::X509Ptr>& certificates,
                                const std::chrono::system_clock::time_point time) {
    for (const auto& certificate : certificates) {
        const auto validity_window = shared::extract_x509_validity_window(certificate.get());
        if (!validity_window) {
            throw_input_error("PCM source certificate has an invalid validity time");
        }
        if (!shared::is_time_within_x509_validity_window(*validity_window, time)) {
            throw_input_error("PCM source certificate is not valid at the supplied time");
        }
    }
}

void validate_signing_leaf_key_algorithm(const shared::X509Ptr& leaf) {
    ERR_clear_error();
    shared::EVPKeyPtr public_key{X509_get_pubkey(leaf.get())};
    const auto key_errors =
        throw_on_openssl_allocation_error("PCM source signing leaf public-key parsing failed internally");
    if (!public_key) {
        throw_input_error(openssl_error("PCM source signing leaf has no usable public key", key_errors));
    }

    if (EVP_PKEY_base_id(public_key.get()) != EVP_PKEY_EC) {
        throw_input_error("PCM source signing leaf public key is not EC P-384");
    }

    char group_name[80]        = {};
    std::size_t group_name_len = 0;
    const int group_result = EVP_PKEY_get_group_name(public_key.get(), group_name, sizeof(group_name), &group_name_len);
    const auto group_errors =
        throw_on_openssl_allocation_error("PCM source signing leaf EC curve lookup failed internally");
    if (group_result != 1) {
        throw_input_error(openssl_error("PCM source signing leaf EC curve cannot be determined", group_errors));
    }
    if (OBJ_txt2nid(group_name) != NID_secp384r1) {
        throw_input_error("PCM source signing leaf public key is not EC secp384r1/P-384");
    }
}

void validate_inline_chain(const std::vector<shared::X509Ptr>& certificates) {
    try {
        if (!shared::verify_x509_chain_edges(certificates).valid) {
            throw_input_error("PCM source certificate chain contains an invalid certificate edge");
        }
    } catch (const shared::ChainVerificationError&) {
        throw_internal_error("PCM source certificate chain edge validation failed internally");
    }

    validate_signing_leaf_key_algorithm(certificates.front());
}

void verify_pcm_signature(const ParsedPcm& pcm, const std::vector<std::uint8_t>& signing_leaf_der) {
    if (signing_leaf_der.empty()) {
        throw_input_error("signing_leaf_der is empty");
    }

    const auto byte_signature = decode_signature_hex(pcm.signature_hex);
    const auto signature      = shared::to_uint8_bytes(byte_signature);

    ERR_clear_error();
    const bool verified =
        verify_ecdsa_es384_raw(signing_leaf_der, shared::to_uint8_bytes(pcm.signed_bytes), signature);
    throw_on_openssl_allocation_error("PCM source signature verification failed internally");
    if (!verified) {
        throw_input_error("PCM source signature does not match signed bytes");
    }
}

SourceAuthenticityResult authenticate_pcm_source_impl(const ParsedPcm& pcm,
                                                      const std::optional<std::filesystem::path>& trust_anchor,
                                                      const std::chrono::system_clock::time_point time) {
    if (pcm.issuer_certificate_chain.empty()) {
        throw_input_error("PCM source certificate chain is empty");
    }
    validate_inline_chain_size(pcm.issuer_certificate_chain);

    std::vector<shared::X509Ptr> certificates;
    std::vector<std::uint8_t> signing_leaf_der;

    certificates.reserve(pcm.issuer_certificate_chain.size());
    for (const auto& encoded_certificate : pcm.issuer_certificate_chain) {
        const auto der = shared::decode_base64(encoded_certificate);
        if (!der) {
            throw_input_error("PCM source certificate has invalid Base64");
        }

        auto certificate = parse_der_certificate(*der);
        if (certificates.empty()) {
            signing_leaf_der = shared::to_uint8_bytes(*der);
        }
        certificates.push_back(std::move(certificate));
    }

    validate_inline_chain(certificates);
    verify_pcm_signature(pcm, signing_leaf_der);
    validate_pcm_validity(pcm, time);
    validate_certificate_times(certificates, time);

    bool cert_chain_anchor_verified = false;
    if (trust_anchor) {
        auto anchors = load_anchor_certificates(*trust_anchor);
        validate_chain_to_anchors(certificates, std::move(anchors), *trust_anchor, time);
        cert_chain_anchor_verified = true;
    }

    std::string signing_cert_chain_pem;
    for (const auto& certificate : certificates) {
        signing_cert_chain_pem += certificate_to_pem(certificate);
    }

    return SourceAuthenticityResult{std::move(signing_cert_chain_pem), cert_chain_anchor_verified};
}

}  // namespace

SourceAuthenticityError::SourceAuthenticityError(ExitCode exit_code, std::string diagnostic)
    : std::runtime_error(std::move(diagnostic)), exit_code_(exit_code) {}

SourceAuthenticityResult authenticate_pcm_source(const ParsedPcm& pcm,
                                                 const std::optional<std::filesystem::path>& trust_anchor,
                                                 const std::chrono::system_clock::time_point time) {
    try {
        return authenticate_pcm_source_impl(pcm, trust_anchor, time);
    } catch (const SourceAuthenticityError&) {
        throw;
    } catch (const std::exception& e) {
        throw SourceAuthenticityError{
            ExitCode::Internal,
            shared::format("PCM source authentication failed internally: {}", e.what()),
        };
    }
}

}  // namespace intel::dcap::poe::gen
