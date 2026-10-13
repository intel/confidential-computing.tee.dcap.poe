/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/print.h"

#include "cbor_helpers.h"
#include "constants.h"
#include "cose_utils.h"
#include "devid_verification/pcm_parser.h"
#include "error_io.h"
#include "format.h"
#include "id_types.h"
#include "openssl_chain.h"
#include "utility.h"
#include "openssl_utils.h"
#include "utils.h"
#include "rfc3339.h"

#include <cbor.h>
#include <nlohmann/json.hpp>
#include <openssl/x509.h>

#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {

namespace {

using json = nlohmann::ordered_json;
using namespace cbor_helpers;

namespace shared = intel::dcap::poe::shared;

// ─── Formatting helpers ─

// Re-encode a hex string as uppercase, unseparated hex
std::string hex_upper(std::string_view hex) {
    if (hex.size() % 2 != 0)
        throw std::invalid_argument("hex string has odd length");

    std::string out;
    out.reserve(hex.size());
    for (const char c : hex) {
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
            out.push_back(c);
        } else if (c >= 'a' && c <= 'f') {
            out.push_back(static_cast<char>(c - ('a' - 'A')));
        } else {
            throw std::invalid_argument(std::string("Invalid hex character: ") + c);
        }
    }
    return out;
}

json parse_json(const std::vector<uint8_t>& bytes, const std::string& path) {
    try {
        return json::parse(bytes.begin(), bytes.end());
    } catch (const json::parse_error& e) {
        throw std::runtime_error("'" + path + "' is not valid JSON: " + e.what());
    }
}

// ─── Decoders (shared by ctx / tbs / signed-corim) ─

// COSE protected header -> JSON. Unknown keys are ignored (forward-compatible).
json decode_protected(const std::vector<uint8_t>& bytes) {
    CborItem loaded = load(bytes, "protected header");
    cbor_item_t* map = as_map(loaded.get(), "protected header");

    json out = json::object();
    if (cbor_item_t* alg = map_get(map, 1)) {
        const int64_t a = read_alg(alg);
        out["alg"]     = a;
        out["algName"] = cose_algorithm_name(a);
    }
    if (cbor_item_t* ct = map_get(map, 3)) {
        if (cbor_isa_string(ct) && !cbor_string_is_indefinite(ct)) {
            out["contentType"] = as_tstr(ct, "content-type");
        }
    }
    if (cbor_item_t* kid = map_get(map, 4)) {
        out["kid"] = bytes_to_hex(as_bstr(kid, "kid"));
    }
    if (cbor_item_t* cwt = map_get(map, 15)) {
        cbor_item_t* claims = as_map(cwt, "CWT-Claims");
        if (cbor_item_t* iss = map_get(claims, 1)) {
            out["signerName"] = as_tstr(iss, "signer-name (CWT iss)");
        }
    }
    if (cbor_item_t* uri = map_get_text(map, "tee.refresh-uri")) {
        cbor_item_t* inner = unwrap_tag(uri, 32, "tee.refresh-uri");
        out["refreshUri"] = as_tstr(inner, "tee.refresh-uri");
    }
    return out;
}

// Walk conditions/endorsements down to a measurement-value map and return the
// value at integer key `mval_key` (e.g. -101 PIID, -401 owner-name).
cbor_item_t* measurement_value(cbor_item_t* triples, uint64_t group_key,
                               int64_t mval_key, std::string_view what) {
    cbor_item_t* group = map_get(triples, 10);  // 10 = endorsed-triples
    cbor_item_t* triple_rec = arr_at(as_array(group, "triples/10"), 0, "triples/10");
    cbor_item_t* records = as_array(triple_rec, what);
    // group_key: 0 = conditions, 1 = endorsements.
    cbor_item_t* record_list =
        arr_at(records, group_key, "triple-record");
    cbor_item_t* record = arr_at(as_array(record_list, "record-list"), 0, "record-list");
    cbor_item_t* meas_list = arr_at(as_array(record, "record"), 1, "record");
    cbor_item_t* meas_map = arr_at(as_array(meas_list, "measurement-list"), 0,
                                   "measurement-list");
    cbor_item_t* mval = map_get(as_map(meas_map, "measurement-map"), 1);
    if (!mval) throw std::runtime_error(std::string(what) + ": missing measurement value map");
    return map_get(as_map(mval, "measurement-value-map"), mval_key);
}

// Unsigned CoRIM payload (#6.501) -> JSON: profile, rim-validity, PIID
// (uppercase hex per spec) and owner-name.
json decode_corim_payload(const std::vector<uint8_t>& bytes) {
    CborItem loaded = load(bytes, "CoRIM payload");
    cbor_item_t* corim = as_map(unwrap_tag(loaded.get(), 501, "CoRIM payload"),
                                "CoRIM map");

    json out = json::object();

    if (cbor_item_t* id = map_get(corim, 0)) {
        out["corimId"] = bytes_to_hex(as_bstr(id, "corim-id"));
    }
    if (cbor_item_t* profile = map_get(corim, 3)) {
        cbor_item_t* profile_value = profile;
        if (cbor_isa_tag(profile)) {
            profile_value = unwrap_tag(profile, 32, "profile");
        }
        out["profile"] = as_tstr(profile_value, "profile");
    }
    if (cbor_item_t* validity = map_get(corim, 4)) {
        cbor_item_t* vm = as_map(validity, "rim-validity");
        json rv = json::object();
        if (cbor_item_t* nb = map_get(vm, 0)) {
            rv["notBefore"] = shared::format_rfc3339(std::chrono::system_clock::from_time_t(
                as_epoch_time(nb, "rim-validity not-before")));
        }
        if (cbor_item_t* na = map_get(vm, 1)) {
            rv["notAfter"] = shared::format_rfc3339(std::chrono::system_clock::from_time_t(
                as_epoch_time(na, "rim-validity not-after")));
        }
        out["rimValidity"] = std::move(rv);
    }

    // tags -> [ #6.506(comid-bstr) ] -> CoMID map -> triples.
    if (cbor_item_t* tags = map_get(corim, 1)) {
        cbor_item_t* tag0 = arr_at(as_array(tags, "corim-tags"), 0, "corim-tags");
        const auto comid_bytes = as_bstr(unwrap_tag(tag0, 506, "concise-mid-tag"),
                                         "comid bytes");
        CborItem comid_loaded = load(comid_bytes, "CoMID");
        cbor_item_t* comid = as_map(comid_loaded.get(), "CoMID");
        cbor_item_t* triples = as_map(map_get(comid, 4), "CoMID triples");

        if (cbor_item_t* piid = measurement_value(triples, /* conditions */ 0, -101,
                                                  "platform-instance-id")) {
            out["platformInstanceId"] = bytes_to_hex(as_bstr(piid, "platform-instance-id"));
        }
        if (cbor_item_t* owner = measurement_value(triples, /* endorsements */ 1, -401,
                                                   "owner-name")) {
            out["ownerName"] = as_tstr(owner, "owner-name");
        }
    }
    return out;
}

// x5chain (array of DER certs) -> ordered list of leaf->root subject CNs.
// Structural read only: no PKIX path or trust-anchor validation is performed.
json decode_x5chain_subjects(const std::vector<std::vector<uint8_t>>& chain) {
    json subjects = json::array();
    for (const auto& der : chain) {
        const uint8_t* p = der.data();
        X509Ptr cert{d2i_X509(nullptr, &p, static_cast<long>(der.size()))};
        if (!cert) {
            throw std::runtime_error("x5chain entry is not valid DER X.509");
        }
        auto cn = shared::extract_x509_name_field(X509_get_subject_name(cert.get()), NID_commonName);
        subjects.push_back(cn.value_or("<no-CN>"));
    }
    return subjects;
}

// Decode the PCM chain only for display; no certificate signature, path, or trust checks.
json decode_pcm_issuer_certificate_chain_subjects(
    const std::vector<std::string>& encoded_chain) {
    std::vector<std::vector<std::byte>> chain;
    chain.reserve(encoded_chain.size());
    for (const auto& encoded : encoded_chain) {
        auto decoded = shared::decode_base64(encoded);

        if (!decoded.has_value()) {
            throw std::runtime_error("issuerCertificateChain entry is not a valid base64 value");
        }

        chain.push_back(std::move(*decoded));
    }

    json subjects = json::array();
    for (const auto& subject : shared::extract_subjects(chain)) {
        if (!subject.has_value()) {
            throw std::runtime_error("Failed to extract issuerCertificateChain entry subject");
        }
        subjects.push_back(*subject);
    }
    return subjects;
}

bool leaf_is_debug(const json& subjects) {
    if (!subjects.is_array() || subjects.empty()) return false;
    const auto& leaf = subjects.front();
    return leaf.is_string() &&
           leaf.get<std::string>().rfind("[DEBUG]", 0) == 0;
}

// ─── Model builders ─

// Map a JSON array of hex strings to uppercase, unseparated hex.
json hex_array_upper(const json& arr) {
    json out = json::array();
    for (const auto& d : arr) {
        if (!d.is_string())
            throw std::runtime_error("expected an array of hex strings");
        out.push_back(hex_upper(d.get<std::string>()));
    }
    return out;
}

json build_identifiers_model(const std::vector<uint8_t>& bytes, const std::string& path) {
    json doc = parse_json(bytes, path);
    if (!doc.is_object())
        throw std::runtime_error("'" + path + "': top-level JSON value must be an object");
    if (!doc.contains("platformInstanceId"))
        throw std::runtime_error("'" + path + "': missing 'platformInstanceId'");
    const auto& piid_val = doc.at("platformInstanceId");
    if (!piid_val.is_string())
        throw std::runtime_error("'" + path + "': 'platformInstanceId' must be a string");
    std::string piid_text;
    try {
        const auto piid = PlatformInstanceId::parse(piid_val.get<std::string>());
        piid_text = std::string(piid.text());
    } catch (const std::invalid_argument& error) {
        throw std::runtime_error(shared::format(
            "Invalid 'platformInstanceId' in '{}': {}", path, error.what()));
    }

    json out = json::object();
    out["kind"] = "identifiers";
    if (doc.contains("syntaxVersion")) {
        const auto& sv = doc.at("syntaxVersion");
        if (!sv.is_number_integer())
            throw std::runtime_error("'" + path + "': 'syntaxVersion' must be an integer");
        out["syntaxVersion"] = sv.get<int>();
    }
    out["platformInstanceId"] = piid_text;
    if (doc.contains("deviceIds")) {
        if (!doc.at("deviceIds").is_array())
            throw std::runtime_error("'" + path + "': 'deviceIds' must be an array");
        out["deviceIds"] = hex_array_upper(doc.at("deviceIds"));
    }
    return out;
}

json build_pcm_model(const std::vector<uint8_t>& bytes) {
    const auto parsed = parse_pcm(std::as_bytes(std::span{bytes}));

    json payload                  = json::object();
    payload["id"]                 = "PCM";
    payload["version"]            = 1;
    payload["issueDate"]          = shared::format_rfc3339(parsed.issue_date);
    payload["nextUpdate"]         = shared::format_rfc3339(parsed.next_update);
    payload["platformInstanceID"] = std::string(parsed.piid.text());
    payload["deviceIDs"]          = json::array();
    for (const auto& device_id : parsed.device_ids)
        payload["deviceIDs"].push_back(std::string(device_id.text()));

    json out                              = json::object();
    out["kind"]                           = "pcm";
    out["payload"]                        = std::move(payload);
    out["signatureBytes"]                 = parsed.signature_hex.size() / 2;
    out["issuerCertificateChainSubjects"] =
        decode_pcm_issuer_certificate_chain_subjects(parsed.issuer_certificate_chain);
    return out;
}

json build_ctx_model(const std::vector<uint8_t>& bytes, const std::string& path) {
    // Decode from the bytes run_print() already read, so print performs a single
    // read of the input (no re-open) and cannot observe a file that changed
    // between autodetection and parsing (TOCTOU).
    CtxEnvelope env = decode_ctx_envelope(bytes, path);

    json out = json::object();
    out["kind"]          = "ctx";
    out["syntaxVersion"] = env.syntax_version;
    out["toolVersion"]   = env.tool_version;
    out["protected"]     = decode_protected(env.protected_bstr);
    out["corim"]         = decode_corim_payload(env.payload_bstr);

    CtxX5Chain x5 = extract_x5chain(env.inner_map);
    json xj = json::object();
    xj["present"] = x5.present;
    if (x5.present) {
        xj["deferred"] = x5.deferred;
        if (!x5.deferred) {
            xj["subjects"] = decode_x5chain_subjects(x5.chain);
        }
    }
    out["x5chain"] = std::move(xj);
    return out;
}

json build_tbs_model(const std::vector<uint8_t>& bytes) {
    CborItem loaded = load(bytes, "TBS");
    cbor_item_t* arr = as_array(loaded.get(), "TBS Sig_Structure");
    if (cbor_array_size(arr) != 4) {
        throw std::runtime_error("TBS Sig_Structure must be a 4-element array");
    }
    const std::string ctx = as_tstr(arr_at(arr, 0, "Sig_Structure"), "Sig_Structure context");
    if (ctx != "Signature1") {
        throw std::runtime_error("TBS Sig_Structure context is \"" + ctx +
                                 "\", expected \"Signature1\"");
    }
    const auto protected_bstr = as_bstr(arr_at(arr, 1, "Sig_Structure"), "protected");
    const auto payload_bstr   = as_bstr(arr_at(arr, 3, "Sig_Structure"), "payload");

    json out = json::object();
    out["kind"]      = "tbs";
    out["protected"] = decode_protected(protected_bstr);
    out["corim"]     = decode_corim_payload(payload_bstr);
    return out;
}

json build_signed_corim_model(const std::vector<uint8_t>& bytes) {
    CborItem loaded = load(bytes, "signed CoRIM");
    cbor_item_t* s1 = loaded.get();
    // Accept the COSE_Sign1 either bare or tagged (#6.18). This tool's writer
    // always tags it, but RFC 9052 permits both forms and print is meant to
    // inspect any COSE_Sign1, including ones from third-party producers.
    if (cbor_isa_tag(s1) && cbor_tag_value(s1) == constants::kCoseSign1Tag) {
        s1 = unwrap_tag(s1, constants::kCoseSign1Tag, "COSE_Sign1");
    }
    cbor_item_t* arr = as_array(s1, "COSE_Sign1");
    if (cbor_array_size(arr) != 4) {
        throw std::runtime_error("COSE_Sign1 must be a 4-element array");
    }
    const auto protected_bstr = as_bstr(arr_at(arr, 0, "COSE_Sign1"), "protected");
    cbor_item_t* unprotected  = as_map(arr_at(arr, 1, "COSE_Sign1"), "unprotected header");
    const auto payload_bstr   = as_bstr(arr_at(arr, 2, "COSE_Sign1"), "payload");
    const auto signature      = as_bstr(arr_at(arr, 3, "COSE_Sign1"), "signature");

    json out = json::object();
    out["kind"]             = "signed-corim";
    out["signaturePresent"] = !signature.empty();
    out["signatureBytes"]   = signature.size();
    out["protected"]        = decode_protected(protected_bstr);
    out["corim"]            = decode_corim_payload(payload_bstr);

    // Unprotected header key 33 = x5chain (RFC 9360). A single-cert chain is
    // a bare bstr; a multi-cert chain is an array of bstr.
    if (cbor_item_t* x5 = map_get(unprotected, 33)) {
        std::vector<std::vector<uint8_t>> chain;
        if (cbor_isa_bytestring(x5)) {
            chain.push_back(as_bstr(x5, "x5chain"));
        } else {
            cbor_item_t* chain_arr = as_array(x5, "x5chain");
            if (cbor_array_size(chain_arr) < 2) {
                throw std::runtime_error("x5chain array must contain at least 2 certificates");
            }
            for (size_t i = 0; i < cbor_array_size(chain_arr); ++i) {
                chain.push_back(as_bstr(cbor_array_handle(chain_arr)[i], "x5chain entry"));
            }
        }
        json xj = json::object();
        xj["subjects"] = decode_x5chain_subjects(chain);
        xj["debug"]    = leaf_is_debug(xj["subjects"]);
        out["x5chain"] = std::move(xj);
    }
    return out;
}

// ─── Autodetection ─

bool looks_like_json(const std::vector<uint8_t>& bytes) {
    size_t i = 0;
    if (bytes.size() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        i = 3;
    for (; i < bytes.size(); ++i) {
        const unsigned char b = bytes[i];
        if (std::isspace(b)) continue;
        return b == '{' || b == '[';
    }
    return false;
}

PrintArtifactType autodetect(const std::vector<uint8_t>& bytes, const std::string& path) {
    if (looks_like_json(bytes)) {
        json doc = parse_json(bytes, path);
        if (doc.is_object() && doc.contains("platformComposition")) return PrintArtifactType::kPcm;
        if (doc.is_object() && doc.contains("platformInstanceId"))  return PrintArtifactType::kIdentifiers;
        throw std::runtime_error(
            "'" + path + "': unrecognized JSON artefact (expected platform_identifiers or a PCM)");
    }

    // Otherwise sniff the CBOR head.
    CborItem item = load(bytes, "'" + path + "'");
    cbor_item_t* top = item.get();
    if (cbor_isa_tag(top)) {
        const uint64_t tag = cbor_tag_value(top);
        if (tag == constants::kPoeCtxTag) return PrintArtifactType::kCtx;
        if (tag == 18)                    return PrintArtifactType::kSignedCorim;
        throw std::runtime_error("'" + path + "': unrecognized CBOR tag #6." +
                                 std::to_string(tag));
    }
    if (cbor_isa_array(top) && cbor_array_size(top) == 4) {
        // tbs: ["Signature1", ...]; signed-corim: [protected_bstr, ...].
        cbor_item_t* first = cbor_array_handle(top)[0];
        if (cbor_isa_string(first))     return PrintArtifactType::kTbs;
        if (cbor_isa_bytestring(first)) return PrintArtifactType::kSignedCorim;
    }
    throw std::runtime_error("'" + path + "': unrecognized CBOR artefact "
                             "(not a ctx envelope, TBS, or signed CoRIM)");
}

// ─── Pretty-printed rendering ─

constexpr size_t kLabelWidth = 16;

// Escape C0 control bytes (0x00-0x1F) and DEL (0x7F) as \xNN before writing to
// the terminal. Pretty-print emits untrusted strings (X.509 subject CNs,
// owner / signer names, URIs); an embedded ESC or CR could otherwise rewrite
// prior lines or inject ANSI sequences (terminal-output injection). Printable
// ASCII and UTF-8 multi-byte sequences (>= 0x80) are passed through unchanged so
// legitimate non-ASCII names render correctly. JSON mode does not need this: the
// serializer escapes control characters per RFC 8259.
std::string sanitize_for_terminal(std::string_view value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(value.size());
    for (const char ch : value) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7F) {
            out += "\\x";
            out.push_back(kHex[(c >> 4) & 0xF]);
            out.push_back(kHex[c & 0xF]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

void print_kv(std::string_view label, const std::string& value) {
    std::cout << "  " << label;
    for (size_t i = label.size(); i < kLabelWidth; ++i) std::cout << ' ';
    std::cout << ": " << sanitize_for_terminal(value) << '\n';
}

// Print each entry of a JSON string array as "<prefix>[i] : value".
void print_indexed(std::string_view prefix, const json& arr) {
    for (size_t i = 0; i < arr.size(); ++i)
        print_kv(std::string(prefix) + "[" + std::to_string(i) + "]",
                 arr[i].get<std::string>());
}

void render_protected(const json& p) {
    std::cout << "protected header:\n";
    if (p.contains("alg")) {
        print_kv("algorithm", p.value("algName", std::string{}) + " (" +
                              std::to_string(p["alg"].get<int64_t>()) + ")");
    }
    if (p.contains("kid"))         print_kv("kid", p["kid"].get<std::string>());
    if (p.contains("contentType")) print_kv("content-type", p["contentType"].get<std::string>());
    if (p.contains("signerName"))  print_kv("signer-name", p["signerName"].get<std::string>());
    if (p.contains("refreshUri"))  print_kv("refresh-uri", p["refreshUri"].get<std::string>());
}

void render_corim(const json& c) {
    std::cout << "CoRIM payload:\n";
    if (c.contains("profile")) print_kv("profile", c["profile"].get<std::string>());
    if (c.contains("rimValidity")) {
        const auto& rv = c["rimValidity"];
        if (rv.contains("notBefore")) print_kv("not-before", rv["notBefore"].get<std::string>());
        if (rv.contains("notAfter"))  print_kv("not-after", rv["notAfter"].get<std::string>());
    }
    if (c.contains("platformInstanceId"))
        print_kv("platform-id", c["platformInstanceId"].get<std::string>());
    if (c.contains("ownerName")) print_kv("owner-name", c["ownerName"].get<std::string>());
    if (c.contains("corimId"))   print_kv("corim-id", c["corimId"].get<std::string>());
}

void render_x5chain(const json& x) {
    std::cout << "x5chain:\n";
    if (!x.value("present", true)) {
        print_kv("present", "no");
        return;
    }
    if (x.value("deferred", false)) {
        print_kv("status", "deferred (resolved at sign time)");
        return;
    }
    if (x.contains("subjects")) print_indexed("cert", x["subjects"]);
    if (x.value("debug", false)) {
        print_kv("debug", "yes ([DEBUG] leaf certificate)");
    }
}

void print_pretty(const json& m) {
    const std::string kind = m.value("kind", std::string{});
    std::cout << "kind: " << kind << '\n';

    if (kind == "identifiers") {
        if (m.contains("syntaxVersion"))
            print_kv("syntaxVersion", std::to_string(m["syntaxVersion"].get<int>()));
        print_kv("platform-id", m["platformInstanceId"].get<std::string>());
        if (m.contains("deviceIds")) print_indexed("device", m["deviceIds"]);
        return;
    }

    if (kind == "pcm") {
        const auto& payload = m.at("payload");
        for (const char* key : {"id", "version", "issueDate", "nextUpdate"}) {
            const auto& value = payload.at(key);
            print_kv(key, value.is_string() ? value.get<std::string>() : value.dump());
        }
        print_kv("platform-id", payload.at("platformInstanceID").get<std::string>());
        print_indexed("device", payload.at("deviceIDs"));

        const size_t signature_bytes = m.at("signatureBytes").get<size_t>();
        print_kv("signatureBytes", std::to_string(signature_bytes) + " bytes");
        std::cout << "issuer certificate chain:\n";
        print_indexed("cert", m.at("issuerCertificateChainSubjects"));
        return;
    }

    if (kind == "ctx") {
        print_kv("syntaxVersion", std::to_string(m["syntaxVersion"].get<uint64_t>()));
        print_kv("toolVersion", m["toolVersion"].get<std::string>());
        render_protected(m["protected"]);
        render_corim(m["corim"]);
        render_x5chain(m["x5chain"]);
        return;
    }

    if (kind == "tbs") {
        render_protected(m["protected"]);
        render_corim(m["corim"]);
        return;
    }

    if (kind == "signed-corim") {
        print_kv("signature", m.value("signaturePresent", false)
                                  ? "present (" + std::to_string(m.value("signatureBytes", 0)) +
                                        " bytes)"
                                  : "absent");
        render_protected(m["protected"]);
        if (m.contains("x5chain")) render_x5chain(m["x5chain"]);
        render_corim(m["corim"]);
        return;
    }
}

const char* type_name(PrintArtifactType t) {
    switch (t) {
        case PrintArtifactType::kIdentifiers: return "identifiers";
        case PrintArtifactType::kCtx:         return "ctx";
        case PrintArtifactType::kTbs:         return "tbs";
        case PrintArtifactType::kSignedCorim: return "signed-corim";
        case PrintArtifactType::kPcm:         return "pcm";
        case PrintArtifactType::kAuto:        return "auto";
    }
    return "auto";
}

}  // namespace

ExitCode run_print(const PrintParams& params) {
    // 1. Read the input bytes (Input on any I/O error).
    std::vector<uint8_t> bytes;
    try {
        bytes = read_file_bytes(params.inputFile);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    // 2. Resolve the artefact type: honour --type strictly, else autodetect.
    PrintArtifactType type = params.type;
    try {
        if (type == PrintArtifactType::kAuto) {
            type = autodetect(bytes, params.inputFile);
        }
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    if (params.verbose) {
        std::cerr << "[INFO] print: " << params.inputFile << " parsed as type '"
                  << type_name(type) << "'\n";
    }

    // 3. Parse strictly against the resolved family and build the model. A
    //    mismatch (e.g. forced --type that does not match the bytes) surfaces
    //    here as a parse failure -> Input, with no autodetect fallback.
    json model;
    try {
        switch (type) {
            case PrintArtifactType::kIdentifiers:
                model = build_identifiers_model(bytes, params.inputFile);
                break;
            case PrintArtifactType::kPcm:
                model = build_pcm_model(bytes);
                break;
            case PrintArtifactType::kCtx:
                model = build_ctx_model(bytes, params.inputFile);
                break;
            case PrintArtifactType::kTbs:
                model = build_tbs_model(bytes);
                break;
            case PrintArtifactType::kSignedCorim:
                model = build_signed_corim_model(bytes);
                break;
            case PrintArtifactType::kAuto:
                // Unreachable: autodetect always resolves to a concrete type.
                throw std::runtime_error("internal: unresolved artefact type");
        }
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    // 4. Render. JSON mode emits a single object on stdout; otherwise a
    //    pretty-printed summary. Rendering failures are Internal.
    try {
        if (params.json) {
            std::cout << model.dump(2) << '\n';
        } else {
            print_pretty(model);
        }
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Internal);
    }

    return ExitCode::Success;
}

}  // namespace intel::dcap::poe::gen
