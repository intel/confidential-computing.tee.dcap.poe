/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "config/poe_config.h"

#include "config_path.h"
#include "constants.h"

#include <yaml-cpp/yaml.h>

#include <cstdlib>
#include <filesystem>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#ifndef POE_DEFAULT_CONFIG
#define POE_DEFAULT_CONFIG ""
#endif

namespace intel::dcap::poe::gen {

namespace {

namespace fs = std::filesystem;

/// Accumulates every schema violation found while parsing so they can be
/// reported together in a single pass rather than failing on the first one.
class SchemaErrors {
public:
    void add(std::string message) { messages_.push_back(std::move(message)); }
    bool empty() const { return messages_.empty(); }

    std::string combined(const std::string& path) const {
        std::string out = "config '" + path + "' is invalid:";
        for (const auto& m : messages_) out += "\n  - " + m;
        return out;
    }

private:
    std::vector<std::string> messages_;
};

std::string key_name(const YAML::Node& key) {
    return key.IsScalar() ? key.as<std::string>() : std::string{"<non-scalar>"};
}

void reject_unknown_keys(const YAML::Node& section,
                         const std::string& section_name,
                         const std::set<std::string>& allowed,
                         SchemaErrors& errs) {
    for (const auto& kv : section) {
        const std::string name = key_name(kv.first);
        if (allowed.find(name) == allowed.end()) {
            errs.add("unknown key '" + name + "' in section '" + section_name +
                     "'");
        }
    }
}

/// Returns the named section when it is a mapping. A present-but-non-mapping
/// section records an error and yields a null node so the caller skips it.
YAML::Node section_map(const YAML::Node& doc,
                       const char* name,
                       SchemaErrors& errs) {
    const YAML::Node node = doc[name];
    if (node && !node.IsMap()) {
        errs.add(std::string("section '") + name + "' must be a mapping");
        return YAML::Node{YAML::NodeType::Undefined};
    }
    return node;
}

std::optional<std::string> read_string(const YAML::Node& parent,
                                       const char* key,
                                       const std::string& loc,
                                       SchemaErrors& errs) {
    const YAML::Node node = parent[key];
    if (!node || node.IsNull()) return std::nullopt;
    if (!node.IsScalar()) {
        errs.add(loc + " must be a string");
        return std::nullopt;
    }
    return node.as<std::string>();
}

std::optional<int> read_int(const YAML::Node& parent,
                            const char* key,
                            const std::string& loc,
                            SchemaErrors& errs) {
    const YAML::Node node = parent[key];
    if (!node || node.IsNull()) return std::nullopt;
    try {
        return node.as<int>();
    } catch (const YAML::Exception&) {
        errs.add(loc + " must be an integer");
        return std::nullopt;
    }
}

std::vector<std::string> read_string_list(const YAML::Node& parent,
                                          const char* key,
                                          const std::string& loc,
                                          SchemaErrors& errs) {
    const YAML::Node node = parent[key];
    if (!node || node.IsNull()) return {};
    if (!node.IsSequence()) {
        errs.add(loc + " must be a list of strings");
        return {};
    }
    std::vector<std::string> values;
    for (const auto& item : node) {
        if (!item.IsScalar()) {
            errs.add(loc + " must contain only strings");
            continue;
        }
        values.push_back(item.as<std::string>());
    }
    return values;
}

ScriptConfig parse_script(const YAML::Node& parent,
                          const std::string& section_name,
                          SchemaErrors& errs) {
    ScriptConfig script;
    const YAML::Node node = parent["script"];
    if (!node) return script;
    if (!node.IsMap()) {
        errs.add("'script' in section '" + section_name + "' must be a mapping");
        return script;
    }
    reject_unknown_keys(node, section_name + ".script",
                        {"timeout-seconds", "passthrough-env"}, errs);
    script.timeoutSeconds =
        read_int(node, "timeout-seconds",
                 section_name + ".script.timeout-seconds", errs);
    script.passthroughEnv =
        read_string_list(node, "passthrough-env",
                         section_name + ".script.passthrough-env", errs);
    return script;
}

}  // namespace

PoeConfig load_poe_config(const std::string& path) {
    if (!fs::exists(path)) {
        throw std::runtime_error("config '" + path + "' does not exist");
    }

    YAML::Node doc;
    try {
        doc = YAML::LoadFile(path);
    } catch (const YAML::Exception& e) {
        throw std::runtime_error("failed to parse config '" + path +
                                 "': " + e.what());
    }
    if (!doc.IsMap()) {
        throw std::runtime_error("config '" + path +
                                 "' must be a single YAML mapping");
    }

    SchemaErrors errs;

    const YAML::Node version = doc["config-schema-version"];
    if (!version) {
        errs.add("required key 'config-schema-version' is missing");
    } else if (!version.IsScalar() || version.as<std::string>() != "1") {
        errs.add("'config-schema-version' must be 1; got '" +
                 key_name(version) + "'");
    }

    reject_unknown_keys(
        doc, "<root>",
        {"config-schema-version", "signer", "endorsement", "sign",
         "verify-devid"},
        errs);

    PoeConfig cfg;

    if (const YAML::Node signer = section_map(doc, "signer", errs)) {
        reject_unknown_keys(signer, "signer",
                            {"x5chain", "pubkey", "name", "kid"}, errs);
        cfg.signer.x5chain = read_string(signer, "x5chain", "signer.x5chain", errs);
        cfg.signer.pubkey  = read_string(signer, "pubkey", "signer.pubkey", errs);
        cfg.signer.name    = read_string(signer, "name", "signer.name", errs);
        if (auto kid = read_string(signer, "kid", "signer.kid", errs)) {
            cfg.signer.kid = *kid;
        }
    }

    if (const YAML::Node end = section_map(doc, "endorsement", errs)) {
        reject_unknown_keys(
            end, "endorsement",
            {"owner-name", "not-before", "lifetime-days", "not-after",
             "refresh-uri"},
            errs);
        cfg.endorsement.ownerName =
            read_string(end, "owner-name", "endorsement.owner-name", errs);
        cfg.endorsement.notBefore =
            read_string(end, "not-before", "endorsement.not-before", errs);
        cfg.endorsement.lifetimeDays =
            read_int(end, "lifetime-days", "endorsement.lifetime-days", errs);
        cfg.endorsement.notAfter =
            read_string(end, "not-after", "endorsement.not-after", errs);
        cfg.endorsement.refreshUri =
            read_string(end, "refresh-uri", "endorsement.refresh-uri", errs);
        if (cfg.endorsement.lifetimeDays && cfg.endorsement.notAfter) {
            errs.add("endorsement.lifetime-days and endorsement.not-after are "
                     "mutually exclusive");
        }
    }

    if (const YAML::Node sign = section_map(doc, "sign", errs)) {
        reject_unknown_keys(sign, "sign", {"signature-provider", "script"}, errs);
        cfg.sign.signatureProvider = read_string(
            sign, "signature-provider", "sign.signature-provider", errs);
        cfg.sign.script = parse_script(sign, "sign", errs);
    }

    if (const YAML::Node verify = section_map(doc, "verify-devid", errs)) {
        reject_unknown_keys(
            verify, "verify-devid",
            {"trusted-devid-provider", "pcm-trust-anchor", "script"},
            errs);
        cfg.verifyDeviceIds.trustedDeviceIdProvider = read_string(
            verify, "trusted-devid-provider",
            "verify-devid.trusted-devid-provider", errs);
        cfg.verifyDeviceIds.pcmTrustAnchor = read_string(
            verify, "pcm-trust-anchor", "verify-devid.pcm-trust-anchor", errs);
        cfg.verifyDeviceIds.script = parse_script(verify, "verify-devid", errs);
    }

    if (!errs.empty()) {
        throw std::runtime_error(errs.combined(path));
    }
    return cfg;
}

ConfigSource make_config_source(std::optional<std::string> explicit_path) {
    if (!explicit_path) return std::monostate{};
    return ConfigSource{std::move(*explicit_path)};
}

PoeConfig resolve_config(const ConfigSource& config_source) {
    if (const auto* explicit_path = std::get_if<std::string>(&config_source)) {
        return load_poe_config(*explicit_path);
    }
    if (const auto* snapshot = std::get_if<PoeConfig>(&config_source)) {
        return *snapshot;
    }

    const std::string config_path = resolve_config_path();
    if (config_path.empty()) return {};
    return load_poe_config(config_path);
}

std::string resolve_config_path() {
    return intel::dcap::poe::shared::resolve_config_path(
        "POE_GEN_TOOL_CONFIG", POE_DEFAULT_CONFIG, std::string(constants::kDefaultConfigFileName));
}

}  // namespace intel::dcap::poe::gen
