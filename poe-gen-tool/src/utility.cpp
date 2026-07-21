/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * File: utility.cpp
 *
 * Description: utility functions
 *
 */
#include "utility.h"

#include "openssl_utils.h"
#include "quote_parser/quote_parser.h"
#include "sgx_extension_parser.h"
#include "utils.h"

#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <time.h>     // gmtime_r (POSIX, not in <ctime>)
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>  //for std::exchange
#include <vector>
namespace intel::dcap::poe::gen {

using namespace intel::dcap::poe::shared;
// const value in hex string encoding
constexpr std::size_t PRID_NUMBER_LENGTH = 4;
constexpr std::size_t PLATFORM_INFO_LENGTH = 476;
constexpr std::size_t HEADER_LENGTH = 32;
constexpr std::size_t PIID_LENGTH = 16;
constexpr std::size_t PRID_LENGTH = 16;
constexpr std::size_t VERSION_OFFSET_IN_PM = 18;
constexpr std::size_t TYPE_OFFSET_IN_PM = 20;
constexpr std::size_t VERSION_LENGTH = 2;
constexpr std::size_t TYPE_LENGTH = 1;
constexpr std::size_t MAX_PACKAGE_COUNT = 1024;
constexpr std::size_t FIRST_PRID_OFFSET_IN_PM = 33;
constexpr std::size_t PRID_OFFSET_IN_PM = 81;
// const value in binary encoding
constexpr std::size_t QE_VENDOR_ID_OFFSET = 12;
constexpr std::size_t QE_VENDOR_ID_LENGTH = 16;

constexpr size_t MAX_ALLOWED_FILE_SIZE = size_t{20} * 1024 * 1024;  // 20 MB

constexpr int OUTPUT_SYNTAX_VERSION = 1;

constexpr std::string_view platform_manifest_guid = "178E874B49E44AA599BB3057170925B4";
constexpr std::string_view platform_info_guid = "84947ac684404189902a7e76cd658926";
constexpr std::string_view pairing_receipt_guid = "b40bc4671ab54066b7f960b6504bc18b";
constexpr std::string_view qe_vendor_id = "939A7233F79C4CA9940A0DB3957F0607";

constexpr std::string_view begCert = "-----BEGIN CERTIFICATE-----";
constexpr std::string_view endCert = "-----END CERTIFICATE-----";

[[nodiscard]] std::optional<std::string> reverse_hex_string(std::string_view hex_string) {
    // the string's length must be even
    if (hex_string.length() % 2 != 0 || hex_string.length() == 0) {
        std::cerr << "ERROR: invalid argument,Hex string length must be even and be greater than "
                     "zero. \n";
        return std::nullopt;
    }

    std::string result;
    result.reserve(hex_string.length());
    for (auto it = hex_string.rbegin(); it != hex_string.rend(); it += 2) {
        result += *(it + 1);
        result += *(it);
    }

    return result;
}

bool caseInsensitiveCompare(char a, char b) {
    return tolower(static_cast<unsigned char>(a)) == tolower(static_cast<unsigned char>(b));
}

std::string toLowercase(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}

std::string extractLowerHexField(std::string_view buf,
                                 std::size_t hexOffset,
                                 std::size_t byteLength) {
    const std::size_t hexLength = byteLength * 2;
    if (hexOffset > buf.size() || hexLength > buf.size() - hexOffset) {
        throw std::invalid_argument(
            "hex field out of bounds: offset " + std::to_string(hexOffset) +
            " + " + std::to_string(hexLength) + " exceeds buffer size " +
            std::to_string(buf.size()));
    }
    const std::string_view field = buf.substr(hexOffset, hexLength);
    for (const char ch : field) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (!std::isxdigit(c)) {
            throw std::invalid_argument("non-hex character in hex field");
        }
    }
    return toLowercase(std::string(field));
}

size_t findIgnoreCase(std::string_view str, std::string_view sub) {
    if (sub.empty()) return 0;
    auto it = std::search(str.begin(), str.end(), sub.begin(), sub.end(), caseInsensitiveCompare);

    if (it != str.end()) {
        return static_cast<std::size_t>(it - str.begin());
    }
    return std::string::npos;
}

// Helper to convert ASN1_OCTET_STRING to hex string
std::string octet_string_to_hex(const ASN1_OCTET_STRING& oct) {
    if (!oct.data || oct.length <= 0) return "";
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < oct.length; ++i) {
        oss << std::setw(2) << static_cast<int>(oct.data[i]);
    }
    return oss.str();
}

bool hex_strings_equals_by_byte(std::string_view hex, const char* bin, size_t bin_size) {
    if (hex.size() != bin_size * 2) return false;
    if (hex.empty()) return false;

    auto hex_digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };

    for (size_t i = 0; i < bin_size; ++i) {
        int hi = hex_digit(hex[2 * i]);
        int lo = hex_digit(hex[2 * i + 1]);
        if (hi == -1 || lo == -1) return false;
        if (static_cast<char>((hi << 4) | lo) != bin[i]) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> get_issuer_cn(const X509* cert) {
    if (!cert) return std::nullopt;
    X509_NAME* issuer = X509_get_issuer_name(cert);
    return extract_x509_name_field(issuer, NID_commonName);
}

// get the piid through the piid's extension
std::optional<std::string> getExtension(std::string_view pckCert) {
    BIOPtr bio(BIO_new_mem_buf(pckCert.data(), static_cast<int>(pckCert.size())));
    if (!bio) {
        std::cerr << "ERROR: Failed to create the BIO object from the certificate.\n";
        return std::nullopt;
    }
    X509Ptr cert((PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)));
    if (!cert) {
        std::cerr << "ERROR: Failed to parse the PEM certificate.\n";
        return std::nullopt;
    }

    std::optional<std::string> issuer = get_issuer_cn(cert.get());
    if (!issuer.has_value() || issuer->empty()) {
        std::cerr << "ERROR: Failed to extract issuer CN from certificate.\n";
        return std::nullopt;
    }
    if (std::string::npos == findIgnoreCase(*issuer, "Platform CA")) {
        std::cerr << "ERROR: This certificate is NOT issued by platform CA.\n";
        return std::nullopt;
    }

    try {
        SgxExtensions sgx_exts = parse_sgx_extensions(cert.get());
        if (sgx_exts.platformInstanceId.empty()) {
            std::cerr << "ERROR: Platform Instance ID is not found in extensions.\n";
            return std::nullopt;
        }

        std::ostringstream oss;
        oss << "{\"syntaxVersion\" : " << OUTPUT_SYNTAX_VERSION << ", \"platformInstanceId\" : \"" << toLowercase(sgx_exts.platformInstanceId) << "\"}";
        return oss.str();
    } catch (const SgxExtensionAbsentException&) {
        std::cerr << "ERROR: SGX Extension subtree not found.\n";
        return std::nullopt;
    } catch (const SgxExtensionException&) {
        std::cerr << "ERROR: Platform Instance ID is not found in extensions.\n";
        return std::nullopt;
    }
}

std::unique_ptr<std::ifstream> open_file(std::string_view filename) {
    namespace fs = std::filesystem;
    const fs::path file_path{filename};
    // Check if file exists and get size
    std::error_code ec{};
    auto status = fs::status(file_path, ec);
    if (ec || !fs::is_regular_file(status)) {
        std::cerr << "ERROR: the file " << filename << " doesn't exist.\n";
        return nullptr;
    }

    auto file_size = fs::file_size(file_path, ec);
    if (ec) {
        std::cerr << "ERROR: Failed to get file " << filename << " size.\n ";
        return nullptr;
    }

    // Enforce size limit
    if (file_size > MAX_ALLOWED_FILE_SIZE) {
        std::cerr << "ERROR: File too large: " << filename << " (" << std::to_string(file_size)
                  << " bytes > " << std::to_string(MAX_ALLOWED_FILE_SIZE) << " bytes) \n";
        return nullptr;
    }
    if (0 == file_size) {
        std::cerr << "ERROR: this is one empty file. \n";
        return nullptr;
    }

    auto file_ptr = std::make_unique<std::ifstream>(file_path, std::ios::binary);
    if (!file_ptr->is_open()) {
        std::cerr << "ERROR: Failed to open file: " << filename << "\n";
        return nullptr;
    }
    return file_ptr;
}

std::optional<std::string> retrievePIIDFromCert(std::string_view pemFile) {
    auto file_ptr = open_file(pemFile);
    if (!file_ptr) {
        std::cerr << "ERROR: Could NOT open file " << pemFile << std::endl;
        return std::nullopt;
    }
    std::string certData{std::istreambuf_iterator<char>(*file_ptr),
                         std::istreambuf_iterator<char>{}};

    std::string pckData = "";
    size_t pos_begin = findIgnoreCase(certData, begCert);
    size_t pos_end = findIgnoreCase(certData, endCert);
    if (pos_begin != std::string::npos && pos_end != std::string::npos && pos_end > pos_begin) {
        pckData = certData.substr(pos_begin, pos_end - pos_begin + endCert.size());
    } else {
        std::cerr << "ERROR: Failed to find the PCK cert in the cert file. \n";
        return std::nullopt;
    }

    return getExtension(pckData);
}

std::optional<std::string> retrievePIIDFromQuote(std::string_view quoteFile) {
    auto file_ptr = open_file(quoteFile);
    if (!file_ptr) {
        std::cerr << "ERROR: Could NOT open file " << quoteFile << std::endl;
        return std::nullopt;
    }
    std::string quoteData =
        std::string((std::istreambuf_iterator<char>(*file_ptr)), std::istreambuf_iterator<char>());

    if (quoteData.length() < QE_VENDOR_ID_OFFSET + QE_VENDOR_ID_LENGTH) {
        std::cerr << "ERROR: this is not a valid quote, and the quote's length is too small.\n";
        return std::nullopt;
    }
    const std::uint16_t quote_version = read_quote_version(quoteData);
    if (!is_supported_quote_version(quote_version)) {
        std::cerr << "ERROR: unsupported Quote version " << quote_version
                  << " (supported: v3, v4, v5).\n";
        return std::nullopt;
    }
    if (hex_strings_equals_by_byte(qe_vendor_id, quoteData.data() + QE_VENDOR_ID_OFFSET,
                                   QE_VENDOR_ID_LENGTH) == false) {
        std::cerr << "ERROR: this is not a valid quote. \n";
        return std::nullopt;
    }

    size_t pos_begin = findIgnoreCase(quoteData, begCert);
    size_t pos_end = findIgnoreCase(quoteData, endCert);
    if (pos_begin != std::string::npos && pos_end != std::string::npos && pos_end > pos_begin) {
        std::string pckData = quoteData.substr(pos_begin, pos_end - pos_begin + endCert.size());
        return getExtension(pckData);
    } else {
        std::cerr << "ERROR: Failed to find the PCK cert in the quote. \n";
        return std::nullopt;
    }
}

std::optional<std::string> retrievePIIDAndPRIDsFromPM(std::string_view filename,
                                                       bool includeDeviceIds) {
  try {
    auto file_ptr = open_file(filename);
    if (!file_ptr) {
        std::cerr << "ERROR: Could NOT open file " << filename << std::endl;
        return std::nullopt;
    }

    file_ptr->seekg(0, std::ios::end);
    const std::streamsize size = file_ptr->tellg();
    if (size < 0) {
        std::cerr << "ERROR: Failed to determine file size :" << filename << std::endl;
        return std::nullopt;
    }
    file_ptr->seekg(0, std::ios::beg);
    std::string fileBuffer(static_cast<size_t>(size), '\0');
    if (!file_ptr->read(fileBuffer.data(), size)) {
        std::cerr << "ERROR: Failed to read file :" << filename << std::endl;
        return std::nullopt;
    }

    // check the platform manifest's version and type
    size_t pos = findIgnoreCase(fileBuffer, platform_manifest_guid);
    if (pos == std::string::npos) {
        std::cerr << "ERROR: Could NOT find the platform manifest GUID." << std::endl;
        return std::nullopt;
    }

    if (fileBuffer.length() < pos + TYPE_OFFSET_IN_PM * 2 + TYPE_LENGTH * 2) {
        std::cerr << "ERROR: this is one invalid platform manifest, the size is too small. \n";
        return std::nullopt;
    }
    std::string version = fileBuffer.substr(pos + VERSION_OFFSET_IN_PM * 2, VERSION_LENGTH * 2);
    std::string type = fileBuffer.substr(pos + TYPE_OFFSET_IN_PM * 2, TYPE_LENGTH * 2);
    std::optional<std::string> result = reverse_hex_string(version);
    if (result.has_value()) {
        const int versionVal = std::stoi(*result, nullptr, 16);
        if (1 != versionVal) {
            std::cerr << "ERROR: the platform manifest's version is not correct" << std::endl;
            std::cerr << "the actual version is: " << versionVal
                      << "; the expected version is 1." << std::endl;
            return std::nullopt;
        }
    } else {
        std::cerr << "ERROR: Can NOT parse platform manifest header version.\n";
        return std::nullopt;
    }
    if (0 != std::stoi(type, nullptr, 16)) {
        std::cerr << "ERROR: the platform manifest's type is not correct" << std::endl;
        std::cerr << "the actual type is: " << std::stoi(type, nullptr, 16)
                  << "; the expected type is 0." << std::endl;
        return std::nullopt;
    }

    // check the platform info's version and type
    pos = findIgnoreCase(fileBuffer, platform_info_guid);
    if (pos == std::string::npos) {
        std::cerr << "ERROR: Failed to find the platform instance id." << std::endl;
        return std::nullopt;
    }

    if (fileBuffer.length() < pos + TYPE_OFFSET_IN_PM * 2 + TYPE_LENGTH * 2) {
        std::cerr << "ERROR: this is one invalid platform manifest, the size is too small. \n";
        return std::nullopt;
    }
    version = fileBuffer.substr(pos + VERSION_OFFSET_IN_PM * 2, VERSION_LENGTH * 2);
    type = fileBuffer.substr(pos + TYPE_OFFSET_IN_PM * 2, TYPE_LENGTH * 2);
    result = reverse_hex_string(version);
    if (result.has_value()) {
        const int piVersionVal = std::stoi(*result, nullptr, 16);
        if (1 != piVersionVal) {
            std::cerr << "ERROR: the platform Info's version is not correct" << std::endl;
            std::cerr << "The actual version is:" << piVersionVal
                      << "; the expected version is 1." << std::endl;
            return std::nullopt;
        }
    } else {
        std::cerr << "ERROR: Can NOT parse platform info version.\n";
        return std::nullopt;
    }
    if (0 != std::stoi(type, nullptr, 16)) {
        std::cerr << "ERROR: the platform Info's type is not correct" << std::endl;
        std::cerr << "The actual type is: " << std::stoi(type, nullptr, 16)
                  << "; the expected type is 00." << std::endl;
        return std::nullopt;
    }

    // Ensure the buffer is large enough for the PIID field and the full Platform Info
    if (fileBuffer.length() < pos + HEADER_LENGTH * 2 + PIID_LENGTH * 2 ||
        fileBuffer.length() < pos + PLATFORM_INFO_LENGTH * 2) {
        std::cerr << "ERROR: this is one invalid platform manifest, the size is too small. \n ";
        return std::nullopt;
    }

    std::ostringstream oss;
    oss << "{\n  \"syntaxVersion\" : " << OUTPUT_SYNTAX_VERSION << ",\n  \"platformInstanceId\" : \"";
    oss << extractLowerHexField(fileBuffer, pos + HEADER_LENGTH * 2, PIID_LENGTH)
        << "\"";

    std::string numberOfPackagesString = fileBuffer.substr(
        pos + PLATFORM_INFO_LENGTH * 2 - PRID_NUMBER_LENGTH * 2, PRID_NUMBER_LENGTH * 2);
    result = reverse_hex_string(numberOfPackagesString);
    if (result.has_value() == false) {
        std::cerr << "ERROR: Can NOT parse platform package number.\n";
        return std::nullopt;
    }
    std::size_t numberOfPackages =
        static_cast<std::size_t>(std::stoul(result.value(), nullptr, 16));
    if (numberOfPackages == 0 || numberOfPackages > MAX_PACKAGE_COUNT) {
        std::cerr << "ERROR: Invalid platform package number.\n";
        return std::nullopt;
    }

    if (!includeDeviceIds) {
        // Caller opted out of the deviceIds section; do not require the PRID
        // pairing-receipt region to be present in the manifest.
        oss << "\n}";
    } else {
        pos = findIgnoreCase(fileBuffer, pairing_receipt_guid);
        if (pos == std::string::npos) {
            std::cerr << "ERROR: Failed to find the processor registration ID." << std::endl;
            return std::nullopt;
        }
        oss << ",\n";
        if (fileBuffer.length() < pos + FIRST_PRID_OFFSET_IN_PM * 2 + PRID_LENGTH * 2) {
            std::cerr << "ERROR: this is one invalid platform manifest, the size is too small. \n";
            return std::nullopt;
        }
        // the first PRID
        oss << "  \"deviceIds\" : [\""
            << extractLowerHexField(fileBuffer, pos + FIRST_PRID_OFFSET_IN_PM * 2, PRID_LENGTH)
            << "\"";
        for (std::size_t count = 1; count < numberOfPackages; ++count) {
            if (fileBuffer.length() < pos + PRID_OFFSET_IN_PM * 2 + PRID_LENGTH * 2 * count) {
                std::cerr << "ERROR: this is one invalid platform manifest, the size is too "
                             "small. \n";
                return std::nullopt;
            }
            oss << ", \""
                << extractLowerHexField(fileBuffer,
                                        pos + PRID_OFFSET_IN_PM * 2 + PRID_LENGTH * 2 * (count - 1),
                                        PRID_LENGTH)
                << "\"";
        }
        oss << "]\n}";
    }
    return oss.str();
  } catch (const std::invalid_argument& e) {
      std::cerr << "ERROR: Failed to parse platform manifest field: " << e.what() << "\n";
      return std::nullopt;
  } catch (const std::out_of_range& e) {
      std::cerr << "ERROR: Numeric value out of range: " << e.what() << "\n";
      return std::nullopt;
  }
}

std::vector<uint8_t> read_file_bytes(const std::string& path) {
    namespace fs = std::filesystem;
    std::error_code ec{};
    if (!fs::is_regular_file(path, ec) || ec) {
        throw std::runtime_error("input file does not exist or is not a regular file: " + path);
    }
    const auto size = fs::file_size(path, ec);
    if (ec) {
        throw std::runtime_error("failed to stat file: " + path);
    }
    if (size == 0) {
        throw std::runtime_error("input file is empty: " + path);
    }
    if (size > MAX_ALLOWED_FILE_SIZE) {
        throw std::runtime_error("input file is larger than 20 MB: " + path);
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("failed to open file: " + path);
    }
    std::vector<uint8_t> buf(static_cast<std::size_t>(size));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()),
                  static_cast<std::streamsize>(buf.size()))) {
        throw std::runtime_error("failed to read file: " + path);
    }
    return buf;
}

std::string bytes_to_hex(const std::vector<uint8_t>& bytes, bool upper) {
    static constexpr char hex_upper[] = "0123456789ABCDEF";
    static constexpr char hex_lower[] = "0123456789abcdef";
    const char* hex = upper ? hex_upper : hex_lower;
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex[(b >> 4) & 0xF]);
        out.push_back(hex[b & 0xF]);
    }
    return out;
}

std::string iso_utc(std::time_t t) {
    struct tm tm_utc{};
    if (gmtime_r(&t, &tm_utc) == nullptr) return std::to_string(t);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return buf;
}

std::string default_signed_corim_path_from_input(const std::string& input_file) {
    std::filesystem::path p(input_file);
    p.replace_extension();
    if (p.extension() == ".ctx") {
        p.replace_extension();
    }
    p += ".signed.corim.cbor";
    return p.string();
}

}  // namespace intel::dcap::poe::gen
