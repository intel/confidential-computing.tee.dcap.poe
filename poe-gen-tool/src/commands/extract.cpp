/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "extract.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>

#include "utility.h"

namespace intel::tools::poe {

namespace {

constexpr const char* kSuppressWarningsEnv = "POE_NO_BACKWARD_COMPAT_WARNINGS";

// Platform Manifest header GUID, in Base16 ASCII form (first 32 chars of any PM hex file).
constexpr std::string_view kPlatformManifestHexPrefix = "178E874B49E44AA599BB3057170925B4";

// Opening line of a PEM CERTIFICATE block; other PEM TYPEs are not PckCert.
constexpr std::string_view kPemCertPrefix = "-----BEGIN CERTIFICATE-----";

// Head bytes sniffed for content-type detection (covers longest prefix above).
constexpr std::size_t kProbeBufferBytes = 64;

bool warnings_suppressed() {
    const char* env_value = std::getenv(kSuppressWarningsEnv);
    return env_value != nullptr && std::string_view(env_value) == "1";
}

bool equals_ignore_case(std::string_view a, std::string_view b) {
    return a.size() == b.size() &&
           std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::toupper(static_cast<unsigned char>(x))
                   == std::toupper(static_cast<unsigned char>(y));
           });
}

}  // namespace

std::optional<InputType> detect_input_type(const std::string& fileName) {
    std::ifstream input(fileName, std::ios::binary);
    if (!input.is_open()) return std::nullopt;

    std::array<unsigned char, kProbeBufferBytes> probe{};
    input.read(reinterpret_cast<char*>(probe.data()),
               static_cast<std::streamsize>(probe.size()));
    const auto bytes_read = static_cast<std::size_t>(input.gcount());
    if (bytes_read == 0) return std::nullopt;

    const std::string_view head(reinterpret_cast<const char*>(probe.data()), bytes_read);

    if (head.starts_with(kPemCertPrefix)) {
        return InputType::kPckCert;
    }

    if (head.size() >= kPlatformManifestHexPrefix.size() &&
        equals_ignore_case(head.substr(0, kPlatformManifestHexPrefix.size()),
                           kPlatformManifestHexPrefix)) {
        return InputType::kPM;
    }

    // Quote: little-endian u16 header version at offset 0 (supported: 3, 4, 5).
    if (bytes_read >= 2) {
        const std::uint16_t version =
            static_cast<std::uint16_t>(probe[0]) |
            static_cast<std::uint16_t>(static_cast<std::uint16_t>(probe[1]) << 8);
        if (version == 3 || version == 4 || version == 5) {
            return InputType::kQuote;
        }
    }

    return std::nullopt;
}

std::istream& operator>>(std::istream& in, InputType& type) {
    std::string token;
    in >> token;

    if (token == "pm") {
        type = InputType::kPM;
    } else if (token == "pck_cert") {
        type = InputType::kPckCert;
    } else if (token == "quote") {
        type = InputType::kQuote;
    } else {
        in.setstate(std::ios::failbit);
    }

    return in;
}

ExitCode run_extract(InputType type, const std::string& fileName, bool verbose,
                     const std::string& outFile, bool includeDeviceIds) {
    auto write_output = [&](const std::string& data) -> bool {
        if (outFile.empty()) {
            std::cout << data << '\n';
            return true;
        }
        // Reject device files, pipes, etc. — only regular files or new paths allowed.
        std::error_code ec;
        auto st = std::filesystem::status(outFile, ec);
        if (!ec && std::filesystem::exists(st) && !std::filesystem::is_regular_file(st)) {
            std::cerr << "[ERROR]: Output path is not a regular file: " << outFile << '\n';
            return false;
        }
        std::ofstream ofs(outFile, std::ios::out | std::ios::trunc);
        if (!ofs) {
            std::cerr << "[ERROR]: Cannot open output file: " << outFile << '\n';
            return false;
        }
        ofs << data << '\n';
        if (!ofs.good()) {
            std::cerr << "[ERROR]: Failed to write to output file: " << outFile << '\n';
            return false;
        }
        return true;
    };
    if (verbose) {
        std::cout << "[INFO] Parameters:\n";
        switch (type) {
            case InputType::kPM:
                std::cout << "  platform manifest file:   " << fileName << "\n\n";
                break;
            case InputType::kPckCert:
                std::cout << "  PCK Certificate:          " << fileName << "\n\n";
                break;
            case InputType::kQuote:
                std::cout << "  quote file:               " << fileName << "\n\n";
                break;
            default:
                break;
        }
    }

    switch (type) {
        case InputType::kPM: {
            std::optional<std::string> result =
                retrievePIIDAndPRIDsFromPM(fileName, includeDeviceIds);
            if (result) {
                if (!includeDeviceIds && !warnings_suppressed()) {
                    std::cerr
                        << "[WARN] PRIDs omitted; pass --deviceids to include them. "
                           "See SECURITY.md. Set "
                        << kSuppressWarningsEnv
                        << "=1 env variable to suppress this warning (will be "
                           "removed in future versions)\n";
                }
                if (!write_output(*result)) return ExitCode::Operational;
                if (verbose) {
                    std::cout << "[OK] Retrieved PIID and PRIDs from platform manifest successfully.\n";
                }
                return ExitCode::Success;
            }
            std::cerr << "[ERROR]: Can NOT retrieve PIID and PRIDs from platform manifest.\n";
            return ExitCode::Input;
        }
        case InputType::kPckCert: {
            std::optional<std::string> result = retrievePIIDFromCert(fileName);
            if (result) {
                if (!write_output(*result)) return ExitCode::Operational;
                if (verbose) {
                    std::cout << "[OK] Retrieved the PIID from PCK certificate successfully.\n";
                }
                return ExitCode::Success;
            }
            std::cerr << "[ERROR]: Can NOT retrieve piid from PCK certificate.\n";
            return ExitCode::Input;
        }
        case InputType::kQuote: {
            std::optional<std::string> result = retrievePIIDFromQuote(fileName);
            if (result) {
                if (!write_output(*result)) return ExitCode::Operational;
                if (verbose) {
                    std::cout << "[OK] Retrieved the PIID from Quote successfully.\n";
                }
                return ExitCode::Success;
            }
            std::cerr << "[ERROR]: Can NOT retrieve piid from Quote.\n";
            return ExitCode::Input;
        }
        default:
            std::cerr << "[ERROR]: Input file was NOT provided.\n";
            return ExitCode::Input;
    }
}

}  // namespace intel::tools::poe
