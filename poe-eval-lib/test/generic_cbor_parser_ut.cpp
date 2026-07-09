/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cbor/generic_cbor_parser.h"
#include <vector>
#include <gtest/gtest.h>

namespace intel::dcap::poe::eval_lib::cbor {
TEST(GenericCborParserTest, MixedMapKeysParseAndAccessCorrectly) {
    // CBOR map with mixed integer and string keys:
    // {
    //   1: "integer_value",
    //   "string_key": "string_value"
    // }
    std::vector<uint8_t> mixed_map_cbor = {
        0xa2,                                                                                // Map of 2 elements
        0x01,                                                                                // Key: 1 (unsigned int)
        0x6d, 0x69, 0x6e, 0x74, 0x65, 0x67, 0x65, 0x72, 0x5f, 0x76, 0x61, 0x6c, 0x75, 0x65,  // Value: "integer_value"
        0x6a, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x5f, 0x6b, 0x65, 0x79,                    // Key: "string_key"
        0x6c, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x5f, 0x76, 0x61, 0x6c, 0x75, 0x65         // Value: "string_value"
    };

    GenericCborParser parser;
    CborValue parsed_value = parser.parse(mixed_map_cbor);

    ASSERT_TRUE(parsed_value.is_object());
    EXPECT_EQ(parsed_value.size(), 2);

    // Test access via integer key
    auto val1 = parsed_value.get(1);
    ASSERT_TRUE(val1.has_value());
    EXPECT_TRUE(val1->is_string());
    EXPECT_EQ(val1->as_string(), "integer_value");

    // Test access via string key
    auto val2 = parsed_value.get("string_key");
    ASSERT_TRUE(val2.has_value());
    EXPECT_TRUE(val2->is_string());
    EXPECT_EQ(val2->as_string(), "string_value");

    // Test get_value_by_path with segment types
    auto path_val1 = parsed_value.get_value_by_path({1});
    ASSERT_TRUE(path_val1.has_value());
    EXPECT_EQ(path_val1->as_string(), "integer_value");

    auto path_val2 = parsed_value.get_value_by_path({"string_key"});
    ASSERT_TRUE(path_val2.has_value());
    EXPECT_EQ(path_val2->as_string(), "string_value");
}

TEST(GenericCborParserTest, NestedPathTraversalTest) {
    // CBOR nested structure:
    // {
    //     "root": {
    //         "nested_map": {
    //             100: [
    //                 "leaf_value"
    //             ]
    //         }
    //     }
    // }
    std::vector<uint8_t> nested_cbor = {
        0xa1,                                                              // Map of 1 element
        0x64, 0x72, 0x6f, 0x6f, 0x74,                                      // Key: "root"
        0xa1,                                                              // Value: Map of 1 element
        0x6a, 0x6e, 0x65, 0x73, 0x74, 0x65, 0x64, 0x5f, 0x6d, 0x61, 0x70,  // Key: "nested_map"
        0xa1,                                                              // Value: Map of 1 element
        0x18, 0x64,                                                        // Key: 100
        0x81,                                                              // Value: Array of 1 element
        0x6a, 0x6c, 0x65, 0x61, 0x66, 0x5f, 0x76, 0x61, 0x6c, 0x75, 0x65   // Value: "leaf_value"
    };

    GenericCborParser parser;
    CborValue parsed_value = parser.parse(nested_cbor);

    // Perform nested path traversal
    auto leaf_val = parsed_value.get_value_by_path({"root", "nested_map", 100, 0});
    ASSERT_TRUE(leaf_val.has_value());
    EXPECT_TRUE(leaf_val->is_string());
    EXPECT_EQ(leaf_val->as_string(), "leaf_value");
}
}  // namespace intel::dcap::poe::eval_lib::cbor
