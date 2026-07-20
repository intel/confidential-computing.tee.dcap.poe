/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/quote_parser.h"
#include "print/quote_emitter.h"
#include "utility.h"

#include "test_data_loader.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

TEST(QuoteEmitterTest, EmitsJsonAndHumanReadableVariants) {
    const std::vector<std::byte> sgx_v3_quote = test::load_test_data("quote.sgx_v3.dat");

    shared::Quote quote;
    EXPECT_NO_THROW({ quote = shared::parse_quote(sgx_v3_quote); });

    testing::internal::CaptureStdout();
    emit_quote_json(quote);
    const std::string json_out = testing::internal::GetCapturedStdout();
    EXPECT_NE(json_out.find("\"kind\": \"quote\""), std::string::npos);
    EXPECT_NE(json_out.find("\"quoteVersion\": 3"), std::string::npos);

    testing::internal::CaptureStdout();
    emit_quote_human_readable(quote);
    const std::string text_out = testing::internal::GetCapturedStdout();
    EXPECT_NE(text_out.find("TEE Quote:"), std::string::npos);
    EXPECT_NE(text_out.find("quoteVersion:"), std::string::npos);
}

}  // namespace intel::dcap::poe::eval
