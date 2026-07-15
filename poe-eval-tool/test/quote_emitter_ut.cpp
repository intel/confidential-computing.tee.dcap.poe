/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/quote_parser.h"
#include "print/quote_emitter.h"
#include "utility.h"

#include "test_vectors.h"

#include <gtest/gtest.h>

#include <string>

namespace intel::dcap::poe::eval {

TEST(QuoteEmitterTest, EmitsJsonAndHumanReadableVariants) {
    shared::Quote quote;
    EXPECT_NO_THROW({ quote = shared::parse_quote(test::SGX_V3_QUOTE); });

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
