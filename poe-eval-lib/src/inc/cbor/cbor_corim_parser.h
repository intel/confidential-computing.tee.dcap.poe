/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "cbor/corim.h"
#include "cbor/generic_cbor_parser.h"
#include "cbor/cbor_exceptions.h"
#include "cbor/cbor_types.h"

#include <cbor.h>

namespace intel::dcap::poe::eval_lib::cbor {

class CorimParser {
public:
    virtual ~CorimParser() = default;

    CorimParser() : generic_cbor_parser_(std::make_unique<GenericCborParser>()) {}

    explicit CorimParser(std::unique_ptr<GenericCborParser> generic_cbor_parser)
        : generic_cbor_parser_(std::move(generic_cbor_parser)) {}

    template <typename T>
    std::unique_ptr<Corim<T>> parse_corim_base(const std::vector<uint8_t>& corim_data) {
        auto result = generic_cbor_parser_->parse(corim_data);
        // The POE profile wraps COSE_Sign1 in the standard #6.18 tag (RFC 9052
        // section 2, COSE_Sign1_Tagged).
        const auto& cose      = result.as_tag(CborTagId::kCoseSign1);
        auto protected_header = generic_cbor_parser_->parse(cose[0].as_bytes());

        auto check_crit = [](const CborValue& header) {
            auto crit_opt = header.get(static_cast<int64_t>(2));
            if (crit_opt.has_value()) {
                if (crit_opt->is_array() && crit_opt->size() > 0) {
                    throw ParseException("COSE header contains non-empty 'crit' parameter");
                }
            }
        };
        check_crit(protected_header);
        check_crit(cose[1]);

        auto payload_cbor = generic_cbor_parser_->parse(cose[2].as_bytes()).as_tag(CborTagId::kCorim);
        auto corim_base   = std::make_unique<Corim<T>>(payload_cbor);

        corim_base->header.protectedHeader.algId       = protected_header[1].as_int32();
        corim_base->header.protectedHeader.contentType = protected_header[3].as_string();

        // kid (COSE label 4) is a non-critical hint that MAY sit in either the
        // protected or the unprotected bucket, but in exactly one. Read whichever
        // carries it; reject both-present or neither as a parse-class failure.
        auto kid_prot   = protected_header.get(static_cast<int64_t>(4));
        auto kid_unprot = cose[1].get(static_cast<int64_t>(4));
        if (kid_prot.has_value() == kid_unprot.has_value()) {
            throw ParseException("kid (COSE label 4) must appear in exactly one header bucket");
        }
        corim_base->header.protectedHeader.kid = (kid_prot.has_value() ? kid_prot : kid_unprot)->as_bytes();

        auto signer_name_opt = protected_header.get_value_by_path({15, 1});
        if (!signer_name_opt.has_value() || !signer_name_opt->is_string()) {
            throw ParseException("Signer name is missing or malformed");
        }

        corim_base->header.protectedHeader.signerName = signer_name_opt->as_string();

        if (protected_header.get_value_by_path({15, 4}).has_value() ||
            protected_header.get_value_by_path({15, 5}).has_value()) {
            throw ParseException("CWT-Claims contains forbidden claims (nbf/exp)");
        }

        auto dist_point_opt = protected_header.get_value_by_path({"tee.refresh-uri"});
        if (dist_point_opt.has_value()) {
            corim_base->header.protectedHeader.distributionPointUrl =
                dist_point_opt->as_tag(CborTagId::kUri).as_string();
        }

        // Bound the x5chain before allocating to prevent OOM on adversarially crafted input.
        static constexpr std::size_t MAX_CERT_CHAIN_LENGTH = 10;
        static constexpr std::size_t MAX_CERT_SIZE_BYTES   = 65536;  // 64 KB

        // x5chain key = 33 per RFC 9360; treat as optional so a CoRIM without
        // a certificate chain (e.g. test data with stub signature) still parses.
        // Per RFC 9360 section 2, x5chain is `bstr / [2*bstr]`: a lone leaf
        // certificate (no intermediates) is encoded as a bare bstr, while two
        // or more certificates are encoded as an array of bstr.
        const auto x5b_opt = cose[1].get(static_cast<int64_t>(33));
        if (x5b_opt.has_value()) {
            const auto& x5b = x5b_opt.value();
            auto add_cert   = [&corim_base](const CborBytes& der) {
                if (der.size() > MAX_CERT_SIZE_BYTES) {
                    throw ParseException("Certificate in x5chain exceeds " + std::to_string(MAX_CERT_SIZE_BYTES) +
                                         " bytes");
                }
                corim_base->header.unprotectedHeader.x5b.push_back(der);
            };

            if (x5b.is_bytes()) {
                add_cert(x5b.as_bytes());
            } else if (x5b.is_array()) {
                if (x5b.size() < 2) {
                    throw ParseException("x5chain array must contain at least 2 certificates (use bstr for a single cert)");
                }
                if (x5b.size() > MAX_CERT_CHAIN_LENGTH) {
                    throw ParseException("x5chain exceeds maximum certificate count of " +
                                         std::to_string(MAX_CERT_CHAIN_LENGTH));
                }
                for (const auto& item : x5b) {
                    add_cert(item.as_bytes());
                }
            } else {
                throw ParseException("x5chain must be a bstr or an array of bstr");
            }
        }

        corim_base->signature = cose[3].as_bytes();

        auto protected_bytes = cose[0].as_bytes();
        auto payload_bytes   = cose[2].as_bytes();

        cbor_item_uptr signing_input(cbor_new_definite_array(4));
        cbor_item_uptr ctx_identifier(cbor_build_string("Signature1"));
        cbor_item_uptr protected_header_item(cbor_build_bytestring(protected_bytes.data(), protected_bytes.size()));
        cbor_item_uptr add(cbor_build_bytestring(nullptr, 0));
        cbor_item_uptr payload_item(cbor_build_bytestring(payload_bytes.data(), payload_bytes.size()));

        if (!cbor_array_push(signing_input.get(), ctx_identifier.get()) ||
            !cbor_array_push(signing_input.get(), protected_header_item.get()) ||
            !cbor_array_push(signing_input.get(), add.get()) ||
            !cbor_array_push(signing_input.get(), payload_item.get())) {
            throw ParseException("Failed to build COSE Sig_Structure array");
        }

        // Serialize the Sig_Structure CBOR array.
        // cbor_serialize_alloc allocates a heap buffer via malloc(); wrap it in a
        // unique_ptr so it is freed even if the vector constructor throws (OOM).
        uint8_t* raw_buf    = nullptr;
        size_t buf_cap      = 0;
        const size_t length = cbor_serialize_alloc(signing_input.get(), &raw_buf, &buf_cap);
        auto buffer         = std::unique_ptr<uint8_t, decltype(&free)>(raw_buf, free);
        if (length == 0) {
            throw ParseException("Failed to serialize COSE Sig_Structure");
        }

        corim_base->protectedBytes = {buffer.get(), buffer.get() + length};
        return corim_base;
    }

    virtual TagIdentity parse_tag_identity(const CborValue& tag_identity_cbor);

    virtual Entity parse_entity(const CborValue& entity_cbor);

    virtual Hash parse_hash(const CborValue& hash_cbor);

    virtual Triple parse_triple(const CborValue& reference_triple_cbor);

    virtual Env parse_environment(const CborValue& environment_cbor);

    /**
     * Parse comparison type from CBOR item based on template parameter T
     *
     * CBOR format for MaskedEqualsComparison: #6.60010( [ 1, h'<attributes>', h'<attributes_mask>' ] )
     * CBOR format for GreaterOrEqualsComparison: #6.60010( [ 2, '<min_svn>' ] )
     *
     * @tparam T The comparison type to parse (MaskedEqualsComparison or GreaterOrEqualsComparison)
     * @param item CBOR item tagged with 60010 containing array with comparison data
     * @return Parsed comparison object of type T
     * @throws ParseException if item format is invalid or type doesn't match the data
     */
    template <typename T>
    T parse_comparison(const CborValue& item) {
        const auto& comparison = item.as_tag(CborTagId::kComparison);
        const auto type_code   = comparison[0].as_uint();

        if constexpr (std::is_same_v<T, MaskedEqualsComparison>) {
            if (type_code != static_cast<uint64_t>(ComparisonBase::Type::kMaskedEquals)) {
                throw ParseException("Expected MASKED_EQUALS (1) comparison type, got " + std::to_string(type_code));
            }

            if (comparison.size() != 3) {
                throw ParseException("MaskedEqualsComparison requires exactly 3 elements in array");
            }

            MaskedEqualsComparison result;
            result.comparison     = ComparisonBase::Type::kMaskedEquals;
            result.attributes     = comparison[1].as_bytes();
            result.attributesMask = comparison[2].as_bytes();

            return result;
        } else if constexpr (std::is_same_v<T, GreaterOrEqualsComparison>) {
            if (type_code != static_cast<uint64_t>(ComparisonBase::Type::kGreaterOrEquals)) {
                throw ParseException("Expected GREATER_OR_EQUALS (2) comparison type, got " +
                                     std::to_string(type_code));
            }

            if (comparison.size() != 2) {
                throw ParseException("GreaterOrEqualsComparison requires exactly 2 elements in array");
            }

            GreaterOrEqualsComparison result;
            result.comparison = ComparisonBase::Type::kGreaterOrEquals;
            result.value      = comparison[1].as_uint32();

            return result;
        } else {
            throw ParseException("Unsupported comparison type requested");
        }
    }

private:
    std::unique_ptr<GenericCborParser> generic_cbor_parser_;
};

}  // namespace intel::dcap::poe::eval_lib::cbor
