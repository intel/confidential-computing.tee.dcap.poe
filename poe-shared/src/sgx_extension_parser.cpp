/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "sgx_extension_parser.h"
#include "openssl_utils.h"
#include "utils.h"
#include "logging.h"

#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <string_view>

namespace intel::dcap::poe::shared {

namespace {

constexpr std::string_view OID_SGX_EXTENSIONS       = "1.2.840.113741.1.13.1";
constexpr std::string_view OID_FMSPC                = "1.2.840.113741.1.13.1.4";
constexpr std::string_view OID_PLATFORM_INSTANCE_ID = "1.2.840.113741.1.13.1.6";
constexpr std::string_view OID_PCE_ID               = "1.2.840.113741.1.13.1.3";
constexpr std::string_view OID_SGX_TYPE             = "1.2.840.113741.1.13.1.5";
constexpr std::string_view OID_TCB                  = "1.2.840.113741.1.13.1.2";

/*
 * IMPORTANT NOTE: Spec provides different OIDs for these than the QVL source code
 *
 * QVL code:
 * ```cpp
 * // qvl_source/Src/AttestationParsers/test/CommonTestUtils/PCKX509CertGenerator.cpp
 * ...
 * const std::string SGX_PCESVN_OID_STR                = "1.2.840.113741.1.13.1.2.17";
 * const std::string SGX_CPUSVN_OID_STR                = "1.2.840.113741.1.13.1.2.18";
 * ...
 * ```
 *
 * Spec:
 * ```md
 * ...
 * Table: 17b - print --type quote surfaced fields
 * ...
 * cpuSvn    PCK SGX Extension OID 1.2.840.113741.1.13.1.2.1     16-byte hex.
 * pceSvn    PCK SGX Extension OID 1.2.840.113741.1.13.1.2.2     u16 decimal.
 * ...
 * ```
 */
constexpr std::string_view OID_CPU_SVN = "1.2.840.113741.1.13.1.2.18";  // Should be 1.2.840.113741.1.13.1.2.1
constexpr std::string_view OID_PCE_SVN = "1.2.840.113741.1.13.1.2.17";  // Should be 1.2.840.113741.1.13.1.2.2

struct Asn1KeyValuePair {
    const ASN1_OBJECT* oid = nullptr;
    const ASN1_TYPE* value = nullptr;
};

struct ParsedSequence {
    std::vector<Asn1KeyValuePair> pairs;
    std::vector<ASN1TypeStackPtr> keptAliveStacks;
};

ParsedSequence parse_sequence_of_pairs(const STACK_OF(ASN1_TYPE) * stack) {
    if (!stack) {
        return {};
    }

    ParsedSequence result;

    const int num_entries = sk_ASN1_TYPE_num(stack);
    result.pairs.reserve(static_cast<std::size_t>(num_entries));
    result.keptAliveStacks.reserve(static_cast<std::size_t>(num_entries));

    for (int i = 0; i < num_entries; ++i) {
        const ASN1_TYPE* tuple = sk_ASN1_TYPE_value(stack, i);
        if (!tuple || tuple->type != V_ASN1_SEQUENCE) {
            poe_throw_error<SgxExtensionMalformedException>("ASN1 stack entry is not a valid SEQUENCE");
        }

        const unsigned char* tuple_data = tuple->value.sequence->data;
        ASN1TypeStackPtr tuple_stack(d2i_ASN1_SEQUENCE_ANY(nullptr, &tuple_data, tuple->value.sequence->length));
        if (!tuple_stack || sk_ASN1_TYPE_num(tuple_stack.get()) != 2) {
            poe_throw_error<SgxExtensionMalformedException>("Tuple sequence does not contain exactly 2 elements");
        }

        const ASN1_TYPE* oid_entry = sk_ASN1_TYPE_value(tuple_stack.get(), 0);
        const ASN1_TYPE* val_entry = sk_ASN1_TYPE_value(tuple_stack.get(), 1);
        if (!oid_entry || oid_entry->type != V_ASN1_OBJECT || !val_entry) {
            poe_throw_error<SgxExtensionMalformedException>("Invalid OID or value entry in tuple");
        }

        result.pairs.push_back({oid_entry->value.object, val_entry});
        result.keptAliveStacks.push_back(std::move(tuple_stack));
    }

    return result;
}

std::string extract_octet_string_as_hex(const ASN1_TYPE* val_entry, std::string_view field_name,
                                        bool uppercase = false) {
    if (!val_entry || val_entry->type != V_ASN1_OCTET_STRING) {
        poe_throw_error<SgxExtensionMalformedException>("{} value entry is not an OCTET STRING", field_name);
    }
    return bytes_to_hex(asn1_str_to_bytes(val_entry->value.octet_string), uppercase);
}

long extract_int_or_enum(const ASN1_TYPE* val_entry, std::string_view field_name) {
    if (!val_entry || (val_entry->type != V_ASN1_ENUMERATED && val_entry->type != V_ASN1_INTEGER)) {
        poe_throw_error<SgxExtensionMalformedException>("{} value entry is not an ENUMERATED or INTEGER", field_name);
    }
    return (val_entry->type == V_ASN1_ENUMERATED) ? ASN1_ENUMERATED_get(val_entry->value.enumerated)
                                                  : ASN1_INTEGER_get(val_entry->value.integer);
}

}  // namespace

SgxExtensions parse_sgx_extensions(X509* cert) {
    if (!cert) {
        poe_throw_error<SgxExtensionAbsentException>("Null certificate pointer provided");
    }

    ASN1ObjectPtr sgx_ext_oid(OBJ_txt2obj(OID_SGX_EXTENSIONS.data(), 1));
    if (!sgx_ext_oid) {
        poe_throw_error<SgxExtensionException>("Failed to construct ASN1 object for SGX extensions OID: {}",
                                               OID_SGX_EXTENSIONS);
    }

    const int ext_idx = X509_get_ext_by_OBJ(cert, sgx_ext_oid.get(), -1);
    if (ext_idx < 0) {
        poe_throw_error<SgxExtensionAbsentException>("SGX extension subtree OID not found: {}", OID_SGX_EXTENSIONS);
    }

    X509_EXTENSION* sgx_ext = X509_get_ext(cert, ext_idx);
    if (!sgx_ext) {
        poe_throw_error<SgxExtensionMalformedException>("Failed to retrieve SGX extension structure at index {}",
                                                        ext_idx);
    }

    ASN1_OCTET_STRING* ext_data = X509_EXTENSION_get_data(sgx_ext);
    if (!ext_data || ext_data->length <= 0) {
        poe_throw_error<SgxExtensionMalformedException>("SGX extension contains empty or null octet string data");
    }

    const unsigned char* p = ext_data->data;
    ASN1TypeStackPtr outer_stack(d2i_ASN1_SEQUENCE_ANY(nullptr, &p, ext_data->length));
    if (!outer_stack) {
        poe_throw_error<SgxExtensionMalformedException>("Failed to decode outer ASN1 sequence in SGX extensions");
    }

    ASN1ObjectPtr fmspc_oid(OBJ_txt2obj(OID_FMSPC.data(), 1));
    ASN1ObjectPtr piid_oid(OBJ_txt2obj(OID_PLATFORM_INSTANCE_ID.data(), 1));
    ASN1ObjectPtr pce_id_oid(OBJ_txt2obj(OID_PCE_ID.data(), 1));
    ASN1ObjectPtr sgx_type_oid(OBJ_txt2obj(OID_SGX_TYPE.data(), 1));
    ASN1ObjectPtr tcb_oid(OBJ_txt2obj(OID_TCB.data(), 1));
    ASN1ObjectPtr cpu_svn_oid(OBJ_txt2obj(OID_CPU_SVN.data(), 1));
    ASN1ObjectPtr pce_svn_oid(OBJ_txt2obj(OID_PCE_SVN.data(), 1));

    if (!fmspc_oid || !piid_oid || !pce_id_oid || !sgx_type_oid || !tcb_oid || !cpu_svn_oid || !pce_svn_oid) {
        poe_throw_error<SgxExtensionException>("Failed to construct one or more field OID objects");
    }

    SgxExtensions out_exts;
    const auto outer_parsed = parse_sequence_of_pairs(outer_stack.get());
    for (const auto& [entry_obj, val_entry] : outer_parsed.pairs) {
        if (OBJ_cmp(entry_obj, fmspc_oid.get()) == 0) {
            out_exts.fmspc = extract_octet_string_as_hex(val_entry, "FMSPC");
        } else if (OBJ_cmp(entry_obj, piid_oid.get()) == 0) {
            if (!val_entry || val_entry->type != V_ASN1_OCTET_STRING ||
                (val_entry->value.octet_string->length != 16 && val_entry->value.octet_string->length != 32)) {
                poe_throw_error<SgxExtensionMalformedException>(
                    "Platform Instance ID length must be exactly 16 or 32 bytes");
            }
            out_exts.platformInstanceId = extract_octet_string_as_hex(val_entry, "Platform Instance ID", true);
        } else if (OBJ_cmp(entry_obj, pce_id_oid.get()) == 0) {
            out_exts.pceId = extract_octet_string_as_hex(val_entry, "PCE ID");
        } else if (OBJ_cmp(entry_obj, sgx_type_oid.get()) == 0) {
            const long val = extract_int_or_enum(val_entry, "SGX Type");
            switch (val) {
                case 0:
                    out_exts.sgxType = "Standard";
                    break;
                case 1:
                    out_exts.sgxType = "Scalable";
                    break;
                case 2:
                    out_exts.sgxType = "ScalableWithIntegrity";
                    break;
                default:
                    poe_throw_error<SgxExtensionMalformedException>("SGX Type has invalid value: {}", val);
            }
        } else if (OBJ_cmp(entry_obj, tcb_oid.get()) == 0) {
            if (!val_entry || val_entry->type != V_ASN1_SEQUENCE) {
                poe_throw_error<SgxExtensionMalformedException>("TCB value entry is not a SEQUENCE");
            }
            const unsigned char* tcb_data = val_entry->value.sequence->data;
            ASN1TypeStackPtr tcb_stack(d2i_ASN1_SEQUENCE_ANY(nullptr, &tcb_data, val_entry->value.sequence->length));
            if (!tcb_stack) {
                poe_throw_error<SgxExtensionMalformedException>("Failed to decode TCB nested ASN1 sequence");
            }
            const auto tcb_parsed = parse_sequence_of_pairs(tcb_stack.get());
            for (const auto& [tcb_entry_obj, tcb_val_entry] : tcb_parsed.pairs) {
                if (OBJ_cmp(tcb_entry_obj, cpu_svn_oid.get()) == 0) {
                    out_exts.cpuSvn = extract_octet_string_as_hex(tcb_val_entry, "CPU SVN");
                } else if (OBJ_cmp(tcb_entry_obj, pce_svn_oid.get()) == 0) {
                    const long val  = extract_int_or_enum(tcb_val_entry, "PCE SVN");
                    out_exts.pceSvn = static_cast<std::uint16_t>(val);
                }
            }
        }
    }

    return out_exts;
}

}  // namespace intel::dcap::poe::shared
