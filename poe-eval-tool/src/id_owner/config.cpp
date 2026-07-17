/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/config.h"

#include "config_path.h"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cctype>
#include <exception>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#ifndef POE_DEFAULT_CONFIG
#define POE_DEFAULT_CONFIG ""
#endif

namespace intel::dcap::poe::eval {

namespace {

/// Accumulates every schema violation found while walking the config so they can all be reported
/// together in one pass, rather than failing on the first one found.
class SchemaErrors {
public:
    void add(std::string message) { messages_.push_back(std::move(message)); }
    bool empty() const { return messages_.empty(); }

    std::string combined(const std::string& path) const {
        std::string out = "Config file '" + path + "' is invalid:";
        for (const auto& m : messages_)
            out += "\n  - " + m;
        return out;
    }

private:
    std::vector<std::string> messages_;
};

std::string key_name(const YAML::Node& key) {
    return key.IsScalar() ? key.as<std::string>() : std::string{"<non-scalar>"};
}

void collect_unknown_keys(const YAML::Node& section, const std::string& location,
                          const std::vector<std::string>& allowed, SchemaErrors& errs) {
    for (auto it = section.begin(); it != section.end(); ++it) {
        std::string key = key_name(it->first);
        if (std::find(allowed.begin(), allowed.end(), key) == allowed.end()) {
            errs.add("unknown key '" + key + "' in " + location);
        }
    }
}

bool is_string_node(const YAML::Node& node) {
    return node.IsDefined() && node.IsScalar();
}

bool is_int_node(const YAML::Node& node) {
    if (!node.IsDefined() || !node.IsScalar() || node.Tag() == "!" || node.Tag() == "tag:yaml.org,2002:str") {
        return false;
    }

    try {
        std::string s = node.as<std::string>();
        if (s.empty()) return false;

        std::size_t start = 0;
        if (s[0] == '+' || s[0] == '-') {
            start = 1;
        }
        if (start == s.size()) return false;

        for (std::size_t i = start; i < s.size(); ++i) {
            if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
        }

        return true;
    } catch (...) {
        return false;
    }
}

/// Validates the mandatory 'config-schema-version' key, recording any violation instead of throwing.
void validate_schema_version(const YAML::Node& doc, SchemaErrors& errs) {
    const auto ver_node = doc["config-schema-version"];
    if (!ver_node.IsDefined()) {
        errs.add("config-schema-version is mandatory in any loaded config file");
        return;
    }

    if (!is_int_node(ver_node)) {
        errs.add("config-schema-version must be an integer");
        return;
    }

    try {
        int ver = ver_node.as<int>();
        if (ver != 1) {
            errs.add("config-schema-version must be 1; got " + std::to_string(ver));
        }
    } catch (const std::exception&) {
        errs.add("config-schema-version must be an integer");
    }
}

/// Validates the 'trust' section, recording any violation instead of throwing.
void validate_trust_section(const YAML::Node& trust_node, SchemaErrors& errs) {
    if (!trust_node.IsMap()) {
        errs.add("'trust' must be a YAML mapping");
        return;
    }

    collect_unknown_keys(trust_node, "'trust' section", {"poe-trust-anchor"}, errs);

    const auto anchor_node = trust_node["poe-trust-anchor"];
    if (anchor_node.IsDefined() && !is_string_node(anchor_node)) {
        errs.add("'poe-trust-anchor' must be a string");
    }
}

/// Parses a 'logging.verbosity' string into the corresponding LogLevel, or nullopt if it isn't
/// one of the recognized values. Single source of truth for which strings are valid.
std::optional<shared::LogLevel> parse_verbosity(const std::string& verb) {
    if (verb == "quiet") {
        return shared::LogLevel::kError;
    }
    if (verb == "warn") {
        return shared::LogLevel::kWarn;
    }
    if (verb == "info") {
        return shared::LogLevel::kInfo;
    }
    if (verb == "debug") {
        return shared::LogLevel::kDebug;
    }
    return std::nullopt;
}

/// Parses a 'logging.ansi-colour' string into the corresponding AnsiColourMode, or nullopt if it
/// isn't one of the recognized values. Single source of truth for which strings are valid.
std::optional<shared::AnsiColourMode> parse_ansi_colour(const std::string& colour) {
    if (colour == "auto") {
        return shared::AnsiColourMode::kAuto;
    }
    if (colour == "always") {
        return shared::AnsiColourMode::kAlways;
    }
    if (colour == "never") {
        return shared::AnsiColourMode::kNever;
    }
    return std::nullopt;
}

/// Validates the 'logging' section, recording any violation instead of throwing.
void validate_logging_section(const YAML::Node& logging_node, SchemaErrors& errs) {
    if (!logging_node.IsMap()) {
        errs.add("'logging' must be a YAML mapping");
        return;
    }

    collect_unknown_keys(logging_node, "'logging' section", {"verbosity", "ansi-colour"}, errs);

    const auto verbosity_node = logging_node["verbosity"];
    if (verbosity_node.IsDefined()) {
        if (!is_string_node(verbosity_node)) {
            errs.add("logging.verbosity must be a string");
        } else if (!parse_verbosity(verbosity_node.as<std::string>()).has_value()) {
            errs.add("logging.verbosity must be one of: quiet, warn, info, debug");
        }
    }

    const auto colour_node = logging_node["ansi-colour"];
    if (colour_node.IsDefined()) {
        if (!is_string_node(colour_node)) {
            errs.add("logging.ansi-colour must be a string");
        } else if (!parse_ansi_colour(colour_node.as<std::string>()).has_value()) {
            errs.add("logging.ansi-colour must be one of: auto, always, never");
        }
    }
}

/// Parses cfg from an already-validated document (no further errors possible at this point).
IdOwnerConfig parse_config(const YAML::Node& doc) {
    IdOwnerConfig cfg;
    cfg.schemaVersion = doc["config-schema-version"].as<int>();

    const auto trust_node = doc["trust"];
    if (trust_node.IsDefined()) {
        const auto anchor_node = trust_node["poe-trust-anchor"];
        if (anchor_node.IsDefined()) {
            cfg.trustAnchor = anchor_node.as<std::string>();
        }
    }

    const auto logging_node = doc["logging"];
    if (logging_node.IsDefined()) {
        const auto verbosity_node = logging_node["verbosity"];
        if (verbosity_node.IsDefined()) {
            cfg.verbosity = parse_verbosity(verbosity_node.as<std::string>()).value();
        }
        const auto colour_node = logging_node["ansi-colour"];
        if (colour_node.IsDefined()) {
            cfg.ansiColour = parse_ansi_colour(colour_node.as<std::string>()).value();
        }
    }

    return cfg;
}

}  // namespace

IdOwnerConfig load_id_owner_config(const std::string& path) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        throw std::runtime_error("Config file '" + path + "' does not exist");
    }

    YAML::Node doc;
    try {
        doc = YAML::LoadFile(path);
    } catch (const std::exception& e) {
        throw std::runtime_error("Failed to parse config '" + path + "': " + e.what());
    }

    if (!doc.IsMap()) {
        throw std::runtime_error("Config file '" + path + "' must be a YAML mapping");
    }

    // Walk the entire config once, collecting every schema violation -- unknown keys, malformed
    // sections, invalid field types/values, and the mandatory schema-version check -- before
    // reporting.
    SchemaErrors errs;
    collect_unknown_keys(doc, "top level", {"config-schema-version", "trust", "logging"}, errs);
    validate_schema_version(doc, errs);

    const auto trust_node = doc["trust"];
    if (trust_node.IsDefined()) {
        validate_trust_section(trust_node, errs);
    }

    const auto logging_node = doc["logging"];
    if (logging_node.IsDefined()) {
        validate_logging_section(logging_node, errs);
    }

    if (!errs.empty()) {
        throw std::runtime_error(errs.combined(path));
    }

    return parse_config(doc);
}

std::string resolve_config_path() {
    return shared::resolve_config_path("POE_EVAL_TOOL_CONFIG", POE_DEFAULT_CONFIG, "poe-eval-tool.cfg");
}

}  // namespace intel::dcap::poe::eval
