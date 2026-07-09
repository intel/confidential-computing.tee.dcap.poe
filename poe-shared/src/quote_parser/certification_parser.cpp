/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/certification_parser.h"

#include "quote_parser/byte_reader.h"
#include "logging.h"
#include "openssl_utils.h"
#include "quote_parser/quote_parser.h"
#include "sgx_extension_parser.h"

#include <openssl/bio.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <span>
#include "format.h"

namespace intel::dcap::poe::shared {

namespace {

constexpr std::uint16_t CERT_TYPE_PCK_CHAIN       = 5;
constexpr std::uint16_t CERT_TYPE_QE_REPORT_CHAIN = 6;

constexpr std::size_t QE_REPORT_OFFSET = 448;

PemChainInfo parse_pem_chain(std::span<const std::byte> pem_bytes) {
    const char* pem_ptr = reinterpret_cast<const char*>(pem_bytes.data());
    std::size_t pem_len = pem_bytes.size();
    if (pem_len > 0 && pem_ptr[pem_len - 1] == '\0') {
        --pem_len;
    }
    const std::string pem(pem_ptr, pem_len);

    BIOPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) {
        throw InvalidFormatException("Failed to create memory BIO for PEM certificate chain");
    }

    X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    if (!cert) {
        throw InvalidFormatException("Failed to parse PCK leaf certificate from PEM chain");
    }

    std::string pck_leaf_subject = "Unknown";
    X509_NAME* subject_name      = X509_get_subject_name(cert.get());
    if (subject_name != nullptr) {
        const auto extracted_cn = extract_x509_name_field(subject_name, NID_commonName);
        if (extracted_cn.has_value()) {
            pck_leaf_subject = *extracted_cn;
        }
    }

    SgxExtensions sgx_exts;
    try {
        sgx_exts = parse_sgx_extensions(cert.get());
    } catch (const SgxExtensionException& e) {
        throw InvalidFormatException(std::string("SGX extension parsing failed: ") + e.what());
    }

    if (sgx_exts.platformInstanceId.empty()) {
        throw InvalidFormatException("Platform Instance ID is empty in SGX extensions");
    }

    return PemChainInfo{
        .pckLeafSubject     = std::move(pck_leaf_subject),
        .platformInstanceId = std::move(sgx_exts.platformInstanceId),
        .fmspc              = std::move(sgx_exts.fmspc),
        .pceId              = std::move(sgx_exts.pceId),
        .sgxType            = std::move(sgx_exts.sgxType),
        .cpuSvn             = std::move(sgx_exts.cpuSvn),
        .pceSvn             = sgx_exts.pceSvn,
    };
}

[[nodiscard]] std::span<const std::byte> extract_pem_bytes(std::span<const std::byte> certification_bytes) {
    ByteReader reader(certification_bytes);

    std::uint16_t cert_type = 0;
    if (!reader.read_u16(cert_type)) {
        throw InvalidFormatException("Missing bytes at cert type");
    }
    poe_debug("Cert type: {}", cert_type);

    std::uint32_t cert_size = 0;
    if (!reader.read_u32(cert_size)) {
        throw InvalidFormatException("Missing bytes at cert size");
    }
    poe_debug("Cert size: {}", cert_size);

    std::span<const std::byte> cert_payload;
    if (!reader.read_span(cert_size, cert_payload)) {
        throw InvalidFormatException("Missing bytes at cert payload");
    }

    if (cert_type == CERT_TYPE_PCK_CHAIN) {
        return {cert_payload.begin(), cert_payload.end()};
    }

    if (cert_type != CERT_TYPE_QE_REPORT_CHAIN) {
        throw InvalidFormatException(format("Invalid cert type: {}", cert_type));
    }

    if (cert_payload.size() < QE_REPORT_OFFSET + 2) {
        throw InvalidFormatException(format("Cert payload size too small: {}", cert_payload.size()));
    }

    ByteReader qe_reader(cert_payload.subspan(QE_REPORT_OFFSET));
    std::uint16_t auth_data_size = 0;
    if (!qe_reader.read_u16(auth_data_size)) {
        throw InvalidFormatException("Missing bytes at auth data size");
    }
    if (!qe_reader.skip(auth_data_size)) {
        throw InvalidFormatException("Missing bytes at auth data");
    }

    return extract_pem_bytes(qe_reader.remaining_bytes());
}

}  // namespace

PemChainInfo parse_certification(std::span<const std::byte> certification_bytes) {
    auto pem_bytes = extract_pem_bytes(certification_bytes);
    return parse_pem_chain(pem_bytes);
}

}  // namespace intel::dcap::poe::shared
