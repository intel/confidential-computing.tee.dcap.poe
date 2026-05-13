/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "extract.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>

#include "utility.h"

namespace intel::tools::poe {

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

int run_extract(InputType type, const std::string& fileName, bool verbose,
                const std::string& outFile, bool noDeviceIds) {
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

    if (noDeviceIds && type != InputType::kPM) {
        std::cerr << "[WARNING]: --no-deviceids has no effect for type pck_cert/quote.\n";
    }

    switch (type) {
        case InputType::kPM: {
            std::optional<std::string> result = retrievePIIDAndPRIDsFromPM(fileName, !noDeviceIds);
            if (result) {
                if (!write_output(*result)) return 1;
                if (verbose) {
                    std::cout << "[OK] Retrieved PIID and PRIDs from platform manifest successfully.\n";
                }
                return 0;
            }
            std::cerr << "[ERROR]: Can NOT retrieve PIID and PRIDs from platform manifest.\n";
            return 1;
        }
        case InputType::kPckCert: {
            std::optional<std::string> result = retrievePIIDFromCert(fileName);
            if (result) {
                if (!write_output(*result)) return 1;
                if (verbose) {
                    std::cout << "[OK] Retrieved the PIID from PCK certificate successfully.\n";
                }
                return 0;
            }
            std::cerr << "[ERROR]: Can NOT retrieve piid from PCK certificate.\n";
            return 1;
        }
        case InputType::kQuote: {
            std::optional<std::string> result = retrievePIIDFromQuote(fileName);
            if (result) {
                if (!write_output(*result)) return 1;
                if (verbose) {
                    std::cout << "[OK] Retrieved the PIID from Quote successfully.\n";
                }
                return 0;
            }
            std::cerr << "[ERROR]: Can NOT retrieve piid from Quote.\n";
            return 1;
        }
        default:
            std::cerr << "[ERROR]: Input file was NOT provided.\n";
            return 1;
    }
}

}  // namespace intel::tools::poe
