/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "openssl_utils.h"

#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <array>
#include <cctype>
#include <chrono>
#include <limits>
#include <stdexcept>
#include <utility>

namespace intel::dcap::poe::shared {

namespace {

[[nodiscard]] bool openssl_allocation_failure(const unsigned long error) noexcept {
    return error != 0U && ERR_GET_REASON(error) == ERR_R_MALLOC_FAILURE;
}

[[nodiscard]] bool is_pem_whitespace(const char character) noexcept {
    return std::isspace(static_cast<unsigned char>(character)) != 0;
}

[[nodiscard]] std::size_t skip_pem_whitespace(const std::string_view value, std::size_t position) noexcept {
    while (position < value.size() && is_pem_whitespace(value[position])) {
        ++position;
    }
    return position;
}

}  // namespace

DecodedOpenSslErrors decode_openssl_errors() {
    DecodedOpenSslErrors result;
    unsigned long error = 0U;
    while ((error = ERR_get_error()) != 0U) {
        result.allocation_failure = result.allocation_failure || openssl_allocation_failure(error);

        const char* library = ERR_lib_error_string(error);
        const char* reason  = ERR_reason_error_string(error);

        if (!result.text.empty()) {
            result.text += "; ";
        }
        if (reason && *reason) {
            result.text += reason;
        } else if (library && *library) {
            result.text += library;
        } else {
            result.text += "unknown OpenSSL error";
        }
    }
    return result;
}

X509Ptr parse_x509_der(const std::span<const std::byte> der) {
    if (der.empty() || der.size() > static_cast<std::size_t>(std::numeric_limits<long>::max())) {
        return {};
    }

    const auto* begin  = reinterpret_cast<const unsigned char*>(der.data());
    const auto* cursor = begin;
    X509Ptr certificate{d2i_X509(nullptr, &cursor, static_cast<long>(der.size()))};
    if (!certificate || cursor != begin + der.size()) {
        return {};
    }
    return certificate;
}

X509Ptr read_x509_pem(BIO* bio) {
    if (!bio) {
        return {};
    }
    return X509Ptr{PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)};
}

X509Ptr parse_x509_pem(const std::string_view pem) {
    if (pem.empty() || pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return {};
    }

    BIOPtr bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    if (!bio) {
        return {};
    }

    X509Ptr certificate = read_x509_pem(bio.get());
    if (!certificate) {
        return {};
    }

    char buffer[256]{};
    while (true) {
        const int count = BIO_read(bio.get(), buffer, sizeof(buffer));
        if (count < 0) {
            return {};
        }
        if (count == 0) {
            break;
        }
        for (int index = 0; index < count; ++index) {
            if (!is_pem_whitespace(buffer[index])) {
                return {};
            }
        }
    }
    return certificate;
}

std::optional<std::vector<X509Ptr>> parse_x509_pem_bundle(const std::string_view pem) {
    constexpr std::string_view PEM_BEGIN = "-----BEGIN CERTIFICATE-----";
    constexpr std::string_view PEM_END   = "-----END CERTIFICATE-----";

    if (pem.empty()) {
        return std::nullopt;
    }

    std::vector<X509Ptr> certificates;
    std::size_t position = 0;
    while (true) {
        position = skip_pem_whitespace(pem, position);
        if (position == pem.size()) {
            break;
        }
        if (pem.compare(position, PEM_BEGIN.size(), PEM_BEGIN) != 0) {
            return std::nullopt;
        }

        const std::size_t end_marker = pem.find(PEM_END, position + PEM_BEGIN.size());
        if (end_marker == std::string_view::npos) {
            return std::nullopt;
        }
        const std::size_t block_end = end_marker + PEM_END.size();
        auto certificate            = parse_x509_pem(pem.substr(position, block_end - position));
        if (!certificate) {
            return std::nullopt;
        }
        certificates.push_back(std::move(certificate));
        position = block_end;
    }

    if (certificates.empty()) {
        return std::nullopt;
    }
    return certificates;
}

std::optional<std::string> serialize_x509_pem(const X509* cert) {
    if (!cert) {
        return std::nullopt;
    }

    BIOPtr bio{BIO_new(BIO_s_mem())};
    if (!bio || PEM_write_bio_X509(bio.get(), cert) != 1) {
        return std::nullopt;
    }

    BUF_MEM* memory = nullptr;
    if (BIO_get_mem_ptr(bio.get(), &memory) != 1 || !memory || !memory->data || memory->length == 0U) {
        return std::nullopt;
    }
    return std::string{memory->data, memory->length};
}

std::optional<std::int64_t> asn1_time_to_utc_seconds(const ASN1_TIME* value) {
    if (!value) {
        return std::nullopt;
    }

    std::tm fields{};
    if (ASN1_TIME_to_tm(value, &fields) != 1) {
        return std::nullopt;
    }

    const long long year_value = static_cast<long long>(fields.tm_year) + 1900LL;
    const int minimum_year     = static_cast<int>(std::chrono::year::min());
    const int maximum_year     = static_cast<int>(std::chrono::year::max());
    if (year_value < minimum_year || year_value > maximum_year || fields.tm_mon < 0 || fields.tm_mon > 11 ||
        fields.tm_mday < 1 || fields.tm_mday > 31 || fields.tm_hour < 0 || fields.tm_hour > 23 || fields.tm_min < 0 ||
        fields.tm_min > 59 || fields.tm_sec < 0 || fields.tm_sec > 59) {
        return std::nullopt;
    }

    const std::chrono::year_month_day calendar_date{std::chrono::year{static_cast<int>(year_value)},
                                                    std::chrono::month{static_cast<unsigned>(fields.tm_mon + 1)},
                                                    std::chrono::day{static_cast<unsigned>(fields.tm_mday)}};
    if (!calendar_date.ok()) {
        return std::nullopt;
    }

    const auto date_time = std::chrono::sys_days{calendar_date} + std::chrono::hours{fields.tm_hour} +
                           std::chrono::minutes{fields.tm_min} + std::chrono::seconds{fields.tm_sec};
    return std::chrono::duration_cast<std::chrono::duration<std::int64_t>>(date_time.time_since_epoch()).count();
}

std::optional<X509ValidityWindow> extract_x509_validity_window(const X509* cert) {
    if (!cert) {
        return std::nullopt;
    }

    const auto not_before = asn1_time_to_utc_seconds(X509_get0_notBefore(cert));
    const auto not_after  = asn1_time_to_utc_seconds(X509_get0_notAfter(cert));
    if (!not_before || !not_after || *not_before > *not_after) {
        return std::nullopt;
    }

    return X509ValidityWindow{
        .not_before = std::chrono::sys_seconds{std::chrono::seconds{*not_before}},
        .not_after  = std::chrono::sys_seconds{std::chrono::seconds{*not_after}},
    };
}

bool is_time_within_x509_validity_window(const X509ValidityWindow& window,
                                         const std::chrono::system_clock::time_point time) noexcept {
    const auto rounded_down = std::chrono::floor<std::chrono::seconds>(time);
    const auto rounded_up   = std::chrono::ceil<std::chrono::seconds>(time);
    return rounded_down >= window.not_before && rounded_up <= window.not_after;
}

std::vector<std::uint8_t> sha256_of_x509(const X509* cert) {
    if (!cert) {
        throw std::runtime_error("sha256_of_x509: null X509");
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_length = 0;
    if (X509_digest(cert, EVP_sha256(), digest.data(), &digest_length) != 1) {
        throw std::runtime_error("SHA-256 digest of X.509 certificate failed");
    }
    return std::vector<std::uint8_t>{digest.data(), digest.data() + digest_length};
}

std::optional<std::string> extract_x509_name_field(const X509_NAME* name, const int nid) {
    if (name == nullptr) {
        return std::nullopt;
    }

    const int index = X509_NAME_get_index_by_NID(const_cast<X509_NAME*>(name), nid, -1);
    if (index < 0) {
        return std::nullopt;
    }

    const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, index);
    if (entry == nullptr) {
        return std::nullopt;
    }

    const ASN1_STRING* asn1_str = X509_NAME_ENTRY_get_data(entry);
    if (asn1_str == nullptr) {
        return std::nullopt;
    }

    unsigned char* utf8_buf = nullptr;
    const int utf8_len      = ASN1_STRING_to_UTF8(&utf8_buf, asn1_str);
    if (utf8_len < 0 || utf8_buf == nullptr) {
        return std::nullopt;
    }

    std::string result(reinterpret_cast<char*>(utf8_buf), static_cast<std::size_t>(utf8_len));
    OPENSSL_free(utf8_buf);

    return result;
}

bool is_ec_p384(EVP_PKEY* pkey) {
    if (!pkey || EVP_PKEY_get_base_id(pkey) != EVP_PKEY_EC) {
        return false;
    }

    char group[80] = {0};
    std::size_t group_name_len = 0;
    if (EVP_PKEY_get_group_name(pkey, group, sizeof(group), &group_name_len) != 1) {
        return false;
    }

    const std::string_view name(group, group_name_len);
    return name == "P-384" || name == "secp384r1";
}

std::vector<std::uint8_t> sha384_of_spki(EVP_PKEY* pkey) {
    if (!pkey) {
        throw std::runtime_error("sha384_of_spki: null EVP_PKEY");
    }
    constexpr std::size_t SHA384_DIGEST_BYTES = 48;

    const int spki_len = i2d_PUBKEY(pkey, nullptr);
    if (spki_len <= 0) {
        throw std::runtime_error("failed to serialize SubjectPublicKeyInfo");
    }
    std::vector<std::uint8_t> spki(static_cast<std::size_t>(spki_len));
    std::uint8_t* p = spki.data();
    if (i2d_PUBKEY(pkey, &p) != spki_len) {
        throw std::runtime_error("SubjectPublicKeyInfo serialization mismatch");
    }

    std::vector<std::uint8_t> digest(SHA384_DIGEST_BYTES);
    std::size_t out_len = digest.size();
    if (EVP_Q_digest(nullptr, "SHA384", nullptr, spki.data(), spki.size(), digest.data(), &out_len) != 1 ||
        out_len != SHA384_DIGEST_BYTES) {
        throw std::runtime_error("SHA-384 digest of SubjectPublicKeyInfo failed");
    }
    return digest;
}

}  // namespace intel::dcap::poe::shared
