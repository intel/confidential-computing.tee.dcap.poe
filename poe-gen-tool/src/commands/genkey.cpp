/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/genkey.h"

#include "atomic_file.h"
#include "cose_utils.h"   // EvpPkeyPtr, X509Ptr, OsslDeleter

#include "openssl_utils.h"  // shared::sha384_of_spki

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/buffer.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <sys/stat.h>

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace intel::dcap::poe::gen {

namespace {

namespace shared = intel::dcap::poe::shared;

constexpr std::string_view kDebugCnPrefix = "[DEBUG] ";
constexpr std::string_view kRootSubjectCn = "[DEBUG] POE Test Root";

// X.509 v3 wire encoding uses version=2 (zero-based; v3 == value 2).
constexpr long kX509Version3 = 2;

// RFC 5280 §4.1.2.2 caps the serial at 20 octets and requires it be positive.
// 159 bits with the top bit forced set yields a positive value that fits in
// 20 octets after DER encoding (sign bit guaranteed clear).
constexpr int kSerialBits = 159;

constexpr long kSecondsPerDay = 24L * 60L * 60L;

// Cap validity at 10 years. These are short-lived [DEBUG] test certs, so a
// decade is generous; the bound also keeps `days * kSecondsPerDay` well within
// a signed long on every platform (32-bit `long` overflows X509_gmtime_adj()
// past ~24855 days) and rejects absurd inputs early.
constexpr int kMaxValidityDays = 3650;

constexpr const char* kBcRoot = "critical,CA:TRUE,pathlen:0";
constexpr const char* kBcLeaf = "critical,CA:FALSE";
constexpr const char* kKuRoot = "critical,keyCertSign";
constexpr const char* kKuLeaf = "critical,digitalSignature";

template <typename T, void (*Free)(T*)>
using OsslOwn = std::unique_ptr<T, OsslDeleter<T, Free>>;

using BioPtr            = OsslOwn<BIO,                BIO_free_all>;
using BignumPtr         = OsslOwn<BIGNUM,             BN_free>;
using AsnIntPtr         = OsslOwn<ASN1_INTEGER,       ASN1_INTEGER_free>;
using AsnOctetStringPtr = OsslOwn<ASN1_OCTET_STRING,  ASN1_OCTET_STRING_free>;
using AuthKeyIdPtr      = OsslOwn<AUTHORITY_KEYID,    AUTHORITY_KEYID_free>;
using X509NamePtr       = OsslOwn<X509_NAME,          X509_NAME_free>;
using X509ExtPtr        = OsslOwn<X509_EXTENSION,     X509_EXTENSION_free>;

[[noreturn]] void throw_ossl(const char* what) {
    std::string msg = std::string("genkey: ") + what + " failed";
    if (const unsigned long err = ERR_get_error(); err != 0) {
        char buf[256] = {0};
        ERR_error_string_n(err, buf, sizeof(buf));
        msg += ": ";
        msg += buf;
        ERR_clear_error();
    }
    throw std::runtime_error(std::move(msg));
}

EvpPkeyPtr gen_p384_keypair() {
    EvpPkeyPtr pkey{EVP_EC_gen("P-384")};
    if (!pkey) throw_ossl("EVP_EC_gen(P-384)");
    return pkey;
}

AsnIntPtr make_random_serial() {
    BignumPtr bn{BN_new()};
    if (!bn || BN_priv_rand(bn.get(), kSerialBits,
                            BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY) != 1) {
        throw_ossl("BN_priv_rand(serial)");
    }
    AsnIntPtr ai{BN_to_ASN1_INTEGER(bn.get(), nullptr)};
    if (!ai) throw_ossl("BN_to_ASN1_INTEGER");
    return ai;
}

X509NamePtr make_cn_name(std::string_view cn) {
    X509NamePtr name{X509_NAME_new()};
    if (!name) throw_ossl("X509_NAME_new");
    if (X509_NAME_add_entry_by_NID(
            name.get(), NID_commonName, MBSTRING_UTF8,
            reinterpret_cast<const unsigned char*>(cn.data()),
            static_cast<int>(cn.size()), -1, 0) != 1) {
        throw_ossl("X509_NAME_add_entry CN");
    }
    return name;
}

// Add an X509v3 extension declared via the OpenSSL conf syntax. Used for
// BasicConstraints and KeyUsage where the spec value is purely declarative
// ("critical,CA:TRUE,pathlen:0" etc.). SKI/AKI use SHA-384 keyIdentifiers and
// remain hand-built to avoid OpenSSL's default SHA-1 "hash" form.
void add_v3_ext_str(X509* cert, int nid, const char* spec) {
    X509V3_CTX ctx{};
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
    X509ExtPtr ext{X509V3_EXT_conf_nid(nullptr, &ctx, nid, spec)};
    if (!ext || X509_add_ext(cert, ext.get(), -1) != 1) {
        throw_ossl("X509V3_EXT_conf_nid");
    }
}

void add_subject_key_id(X509* cert, const std::vector<std::uint8_t>& ski) {
    AsnOctetStringPtr os{ASN1_OCTET_STRING_new()};
    if (!os
        || ASN1_OCTET_STRING_set(os.get(), ski.data(),
                                 static_cast<int>(ski.size())) != 1) {
        throw_ossl("ASN1_OCTET_STRING_set(SKI)");
    }
    if (X509_add1_ext_i2d(cert, NID_subject_key_identifier, os.get(),
                          /*crit=*/0, X509V3_ADD_DEFAULT) != 1) {
        throw_ossl("add subjectKeyIdentifier");
    }
}

void add_authority_key_id(X509* cert,
                          const std::vector<std::uint8_t>& issuer_ski) {
    AuthKeyIdPtr aki{AUTHORITY_KEYID_new()};
    if (!aki) throw_ossl("AUTHORITY_KEYID_new");
    aki->keyid = ASN1_OCTET_STRING_new();
    if (!aki->keyid
        || ASN1_OCTET_STRING_set(aki->keyid, issuer_ski.data(),
                                 static_cast<int>(issuer_ski.size())) != 1) {
        throw_ossl("AKI keyid set");
    }
    if (X509_add1_ext_i2d(cert, NID_authority_key_identifier, aki.get(),
                          /*crit=*/0, X509V3_ADD_DEFAULT) != 1) {
        throw_ossl("add authorityKeyIdentifier");
    }
}

X509Ptr build_cert(std::string_view subject_cn,
                   std::string_view issuer_cn,
                   long days,
                   EVP_PKEY* subject_pkey,
                   EVP_PKEY* issuer_pkey,
                   const std::vector<std::uint8_t>& issuer_ski,
                   bool is_ca) {
    X509Ptr cert{X509_new()};
    if (!cert) throw_ossl("X509_new");

    if (X509_set_version(cert.get(), kX509Version3) != 1) {
        throw_ossl("X509_set_version");
    }

    AsnIntPtr serial = make_random_serial();
    if (X509_set_serialNumber(cert.get(), serial.get()) != 1) {
        throw_ossl("X509_set_serialNumber");
    }
    if (X509_set_pubkey(cert.get(), subject_pkey) != 1) {
        throw_ossl("X509_set_pubkey");
    }

    {
        X509NamePtr subj = make_cn_name(subject_cn);
        if (X509_set_subject_name(cert.get(), subj.get()) != 1) {
            throw_ossl("X509_set_subject_name");
        }
    }
    {
        X509NamePtr issuer = make_cn_name(issuer_cn);
        if (X509_set_issuer_name(cert.get(), issuer.get()) != 1) {
            throw_ossl("X509_set_issuer_name");
        }
    }

    if (!X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0)) {
        throw_ossl("X509_gmtime_adj(notBefore)");
    }
    if (!X509_gmtime_adj(X509_getm_notAfter(cert.get()),
                         days * kSecondsPerDay)) {
        throw_ossl("X509_gmtime_adj(notAfter)");
    }

    add_v3_ext_str(cert.get(), NID_basic_constraints, is_ca ? kBcRoot : kBcLeaf);
    add_v3_ext_str(cert.get(), NID_key_usage,         is_ca ? kKuRoot : kKuLeaf);
    add_subject_key_id(cert.get(), shared::sha384_of_spki(subject_pkey));
    add_authority_key_id(cert.get(), issuer_ski);

    if (X509_sign(cert.get(), issuer_pkey, EVP_sha384()) == 0) {
        throw_ossl("X509_sign");
    }
    return cert;
}

std::vector<std::uint8_t> bio_to_bytes(BIO* bio) {
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    if (!mem) throw_ossl("BIO_get_mem_ptr");
    return std::vector<std::uint8_t>(mem->data, mem->data + mem->length);
}

std::vector<std::uint8_t> pem_encode_chain(X509* leaf, X509* root) {
    BioPtr bio{BIO_new(BIO_s_mem())};
    if (!bio) throw_ossl("BIO_new(mem) chain");
    if (PEM_write_bio_X509(bio.get(), leaf) != 1) {
        throw_ossl("PEM_write_bio_X509(leaf)");
    }
    if (PEM_write_bio_X509(bio.get(), root) != 1) {
        throw_ossl("PEM_write_bio_X509(root)");
    }
    return bio_to_bytes(bio.get());
}

std::vector<std::uint8_t> pem_encode_private_key(EVP_PKEY* pkey) {
    BioPtr bio{BIO_new(BIO_s_mem())};
    if (!bio) throw_ossl("BIO_new(mem) key");
    if (PEM_write_bio_PrivateKey(bio.get(), pkey, nullptr,
                                 nullptr, 0, nullptr, nullptr) != 1) {
        throw_ossl("PEM_write_bio_PrivateKey");
    }
    return bio_to_bytes(bio.get());
}

}  // namespace

ExitCode run_genkey(const GenkeyParams& params) {
    if (params.days <= 0 || params.days > kMaxValidityDays) {
        std::cerr << "[ERROR]: --days must be in [1, " << kMaxValidityDays
                  << "] (got " << params.days << ")\n";
        return ExitCode::Input;
    }
    if (params.subject.empty() || params.outKey.empty() || params.outChain.empty()) {
        std::cerr << "[ERROR]: --subject, --out-key and --out-chain must be non-empty\n";
        return ExitCode::Input;
    }
    if (params.outKey == params.outChain) {
        std::cerr << "[ERROR]: --out-key and --out-chain must be different paths\n";
        return ExitCode::Input;
    }

    std::vector<std::uint8_t> leaf_key_pem;
    std::vector<std::uint8_t> chain_pem;
    std::string leaf_cn;
    try {
        leaf_cn = std::string(kDebugCnPrefix) + params.subject;

        auto root_key  = gen_p384_keypair();
        const auto root_ski = shared::sha384_of_spki(root_key.get());
        auto root_cert = build_cert(kRootSubjectCn, kRootSubjectCn,
                                    params.days,
                                    root_key.get(), root_key.get(),
                                    root_ski, /*is_ca=*/true);

        auto leaf_key  = gen_p384_keypair();
        auto leaf_cert = build_cert(leaf_cn, kRootSubjectCn,
                                    params.days,
                                    leaf_key.get(), root_key.get(),
                                    root_ski, /*is_ca=*/false);

        leaf_key_pem = pem_encode_private_key(leaf_key.get());
        chain_pem    = pem_encode_chain(leaf_cert.get(), root_cert.get());

        // Wipe and discard the root private key before any I/O.
        // EVP_PKEY_free on EC keys cleanses the private scalar via
        // BN_clear_free -> OPENSSL_cleanse, which is equivalent to
        // explicit_bzero. The root key is never persisted.
        root_key.reset();
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: " << e.what() << '\n';
        return ExitCode::Internal;
    }

    try {
        atomic_write_file(params.outKey, leaf_key_pem, S_IRUSR | S_IWUSR);
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: " << e.what() << '\n';
        return ExitCode::Operational;
    }

    try {
        atomic_write_file(params.outChain, chain_pem);
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: " << e.what() << '\n';
        std::error_code ec;
        std::filesystem::remove(params.outKey, ec);
        return ExitCode::Operational;
    }

    if (params.verbose) {
        std::cerr << "[INFO] genkey wrote debug ES384 chain\n"
                  << "  leaf subject : " << leaf_cn          << '\n'
                  << "  root subject : " << kRootSubjectCn   << '\n'
                  << "  validity     : " << params.days      << " day(s)\n"
                  << "  key file     : " << params.outKey    << '\n'
                  << "  chain file   : " << params.outChain  << " (leaf, root)\n";
    }
    return ExitCode::Success;
}

}  // namespace intel::dcap::poe::gen
