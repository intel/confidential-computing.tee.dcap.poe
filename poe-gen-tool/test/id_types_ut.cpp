/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_types.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen {

TEST(IdTypesTest, PlatformInstanceIdCanonicalizesAndExposesBytes) {
    const auto piid_16                       = PlatformInstanceId::parse("aabbccddeeff00112233445566778899");
    const std::vector<std::byte> expected_16 = {
        std::byte{0xaa}, std::byte{0xbb}, std::byte{0xcc}, std::byte{0xdd}, std::byte{0xee}, std::byte{0xff},
        std::byte{0x00}, std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}, std::byte{0x55},
        std::byte{0x66}, std::byte{0x77}, std::byte{0x88}, std::byte{0x99},
    };

    EXPECT_EQ(piid_16.text(), "AABBCCDDEEFF00112233445566778899");
    EXPECT_EQ(piid_16, PlatformInstanceId::from_bytes(expected_16));
    EXPECT_EQ(piid_16.size(), expected_16.size());
    EXPECT_EQ(piid_16, PlatformInstanceId::parse("AABBCCDDEEFF00112233445566778899"));
    EXPECT_NE(piid_16, PlatformInstanceId::parse("FFEEDDCCBBAA99887766554433221100"));

    const auto piid_32                       = PlatformInstanceId::parse("000102030405060708090A0B0C0D0E0F"
                                                                         "101112131415161718191A1B1C1D1E1F");
    const std::vector<std::byte> expected_32 = {
        std::byte{0x00}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04}, std::byte{0x05},
        std::byte{0x06}, std::byte{0x07}, std::byte{0x08}, std::byte{0x09}, std::byte{0x0a}, std::byte{0x0b},
        std::byte{0x0c}, std::byte{0x0d}, std::byte{0x0e}, std::byte{0x0f}, std::byte{0x10}, std::byte{0x11},
        std::byte{0x12}, std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17},
        std::byte{0x18}, std::byte{0x19}, std::byte{0x1a}, std::byte{0x1b}, std::byte{0x1c}, std::byte{0x1d},
        std::byte{0x1e}, std::byte{0x1f},
    };

    EXPECT_EQ(piid_32.text(), "000102030405060708090A0B0C0D0E0F"
                              "101112131415161718191A1B1C1D1E1F");
    EXPECT_EQ(piid_32, PlatformInstanceId::from_bytes(expected_32));
    EXPECT_EQ(piid_32.size(), expected_32.size());
    EXPECT_EQ(piid_32, PlatformInstanceId::parse("000102030405060708090a0b0c0d0e0f"
                                                 "101112131415161718191a1b1c1d1e1f"));
    EXPECT_NE(piid_32, PlatformInstanceId::parse(std::string(64, 'f')));
}

TEST(IdTypesTest, PlatformInstanceIdConstructsFromBytesAndStreamsAsHex) {
    const std::vector<std::byte> bytes_16 = {
        std::byte{0xaa}, std::byte{0xbb}, std::byte{0xcc}, std::byte{0xdd}, std::byte{0xee}, std::byte{0xff},
        std::byte{0x00}, std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}, std::byte{0x55},
        std::byte{0x66}, std::byte{0x77}, std::byte{0x88}, std::byte{0x99},
    };
    const auto piid_16 = PlatformInstanceId::from_bytes(bytes_16);

    EXPECT_EQ(piid_16.text(), "AABBCCDDEEFF00112233445566778899");
    std::ostringstream output_16;
    output_16 << piid_16;
    EXPECT_EQ(output_16.str(), "AABBCCDDEEFF00112233445566778899");

    const std::vector<std::byte> bytes_32 = {
        std::byte{0x00}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04}, std::byte{0x05},
        std::byte{0x06}, std::byte{0x07}, std::byte{0x08}, std::byte{0x09}, std::byte{0x0a}, std::byte{0x0b},
        std::byte{0x0c}, std::byte{0x0d}, std::byte{0x0e}, std::byte{0x0f}, std::byte{0x10}, std::byte{0x11},
        std::byte{0x12}, std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17},
        std::byte{0x18}, std::byte{0x19}, std::byte{0x1a}, std::byte{0x1b}, std::byte{0x1c}, std::byte{0x1d},
        std::byte{0x1e}, std::byte{0x1f},
    };
    const auto piid_32 = PlatformInstanceId::from_bytes(bytes_32);

    EXPECT_EQ(piid_32.text(), "000102030405060708090A0B0C0D0E0F"
                              "101112131415161718191A1B1C1D1E1F");
    std::ostringstream output_32;
    output_32 << piid_32;
    EXPECT_EQ(output_32.str(), "000102030405060708090A0B0C0D0E0F"
                               "101112131415161718191A1B1C1D1E1F");
}

TEST(IdTypesTest, PlatformInstanceIdValidatesFromBytesSizes) {
    EXPECT_NO_THROW(PlatformInstanceId::from_bytes(std::vector<std::byte>(16)));
    EXPECT_NO_THROW(PlatformInstanceId::from_bytes(std::vector<std::byte>(32)));
    EXPECT_THROW((void)PlatformInstanceId::from_bytes(std::vector<std::byte>(15)), std::invalid_argument);
    EXPECT_THROW((void)PlatformInstanceId::from_bytes(std::vector<std::byte>(17)), std::invalid_argument);
    EXPECT_THROW((void)PlatformInstanceId::from_bytes(std::vector<std::byte>(31)), std::invalid_argument);
    EXPECT_THROW((void)PlatformInstanceId::from_bytes(std::vector<std::byte>(33)), std::invalid_argument);
}

TEST(IdTypesTest, PlatformInstanceIdValidatesWidthsAndHex) {
    EXPECT_NO_THROW(PlatformInstanceId::parse(std::string(32, 'a')));
    EXPECT_NO_THROW(PlatformInstanceId::parse(std::string(64, 'A')));

    const std::vector<std::string> invalid_values = {
        std::string(30, 'a'),
        std::string(66, 'a'),
        std::string(31, 'a'),
        std::string(31, 'a') + "g",
        std::string("0x") + std::string(30, 'a'),
        std::string(15, 'a') + "-" + std::string(16, 'a'),
        std::string(" ") + std::string(31, 'a'),
        std::string(31, 'a') + " ",
    };
    for (const auto& value : invalid_values) {
        EXPECT_THROW((void)PlatformInstanceId::parse(value), std::invalid_argument);
    }
}

TEST(IdTypesTest, InvalidHexCharacterIsReported) {
    std::string error_message;
    try {
        (void)PlatformInstanceId::parse(std::string(31, 'a') + "g");
    } catch (const std::invalid_argument& e) {
        error_message = e.what();
    }
    EXPECT_EQ(error_message, "Invalid hex character: g");
}

TEST(IdTypesTest, DeviceIdCanonicalizesAndExposesBytes) {
    const auto device                     = DeviceId::parse("00112233445566778899aabbccddeeff");
    const std::vector<std::byte> expected = {
        std::byte{0x00}, std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}, std::byte{0x55},
        std::byte{0x66}, std::byte{0x77}, std::byte{0x88}, std::byte{0x99}, std::byte{0xaa}, std::byte{0xbb},
        std::byte{0xcc}, std::byte{0xdd}, std::byte{0xee}, std::byte{0xff},
    };

    EXPECT_EQ(device.text(), "00112233445566778899AABBCCDDEEFF");
    EXPECT_EQ(device, DeviceId::from_bytes(expected));
    EXPECT_EQ(device.size(), expected.size());
    EXPECT_EQ(device, DeviceId::parse("00112233445566778899AABBCCDDEEFF"));
    EXPECT_NE(device, DeviceId::parse("FFEEDDCCBBAA99887766554433221100"));
}

TEST(IdTypesTest, DeviceIdConstructsFromBytesAndStreamsAsHex) {
    const std::vector<std::byte> bytes = {
        std::byte{0x00}, std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}, std::byte{0x55},
        std::byte{0x66}, std::byte{0x77}, std::byte{0x88}, std::byte{0x99}, std::byte{0xaa}, std::byte{0xbb},
        std::byte{0xcc}, std::byte{0xdd}, std::byte{0xee}, std::byte{0xff},
    };
    const auto device = DeviceId::from_bytes(bytes);

    EXPECT_EQ(device.text(), "00112233445566778899AABBCCDDEEFF");
    std::ostringstream output;
    output << device;
    EXPECT_EQ(output.str(), "00112233445566778899AABBCCDDEEFF");
}

TEST(IdTypesTest, DeviceIdValidatesFromBytesSizes) {
    EXPECT_NO_THROW(DeviceId::from_bytes(std::vector<std::byte>(16)));
    EXPECT_THROW((void)DeviceId::from_bytes(std::vector<std::byte>(15)), std::invalid_argument);
    EXPECT_THROW((void)DeviceId::from_bytes(std::vector<std::byte>(17)), std::invalid_argument);
}

TEST(IdTypesTest, DeviceIdValidatesWidthsAndHex) {
    EXPECT_NO_THROW(DeviceId::parse(std::string(32, 'a')));

    const std::vector<std::string> invalid_values = {
        std::string(30, 'a'),
        std::string(34, 'a'),
        std::string(31, 'a'),
        std::string(31, 'a') + "g",
        std::string("0x") + std::string(30, 'a'),
        std::string(15, 'a') + "-" + std::string(16, 'a'),
        std::string(" ") + std::string(31, 'a'),
        std::string(31, 'a') + " ",
    };
    for (const auto& value : invalid_values) {
        EXPECT_THROW((void)DeviceId::parse(value), std::invalid_argument);
    }
}

TEST(IdTypesTest, KeyIdCanonicalizesAndExposesBytes) {
    const auto key_id                     = KeyId::parse("000102030405060708090A0B0C0D0E0F"
                                                         "101112131415161718191A1B1C1D1E1F"
                                                         "202122232425262728292A2B2C2D2E2F");
    const std::vector<std::byte> expected = {
        std::byte{0x00}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04}, std::byte{0x05},
        std::byte{0x06}, std::byte{0x07}, std::byte{0x08}, std::byte{0x09}, std::byte{0x0a}, std::byte{0x0b},
        std::byte{0x0c}, std::byte{0x0d}, std::byte{0x0e}, std::byte{0x0f}, std::byte{0x10}, std::byte{0x11},
        std::byte{0x12}, std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17},
        std::byte{0x18}, std::byte{0x19}, std::byte{0x1a}, std::byte{0x1b}, std::byte{0x1c}, std::byte{0x1d},
        std::byte{0x1e}, std::byte{0x1f}, std::byte{0x20}, std::byte{0x21}, std::byte{0x22}, std::byte{0x23},
        std::byte{0x24}, std::byte{0x25}, std::byte{0x26}, std::byte{0x27}, std::byte{0x28}, std::byte{0x29},
        std::byte{0x2a}, std::byte{0x2b}, std::byte{0x2c}, std::byte{0x2d}, std::byte{0x2e}, std::byte{0x2f},
    };

    EXPECT_EQ(key_id.text(), "000102030405060708090A0B0C0D0E0F"
                             "101112131415161718191A1B1C1D1E1F"
                             "202122232425262728292A2B2C2D2E2F");
    EXPECT_EQ(key_id, KeyId::from_bytes(expected));
    EXPECT_EQ(key_id.size(), expected.size());
    EXPECT_EQ(key_id, KeyId::parse("000102030405060708090a0b0c0d0e0f"
                                   "101112131415161718191a1b1c1d1e1f"
                                   "202122232425262728292a2b2c2d2e2f"));
    EXPECT_NE(key_id, KeyId::parse(std::string(96, 'f')));
}

TEST(IdTypesTest, KeyIdConstructsFromBytesAndStreamsAsHex) {
    const std::vector<std::byte> bytes = {
        std::byte{0x00}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04}, std::byte{0x05},
        std::byte{0x06}, std::byte{0x07}, std::byte{0x08}, std::byte{0x09}, std::byte{0x0a}, std::byte{0x0b},
        std::byte{0x0c}, std::byte{0x0d}, std::byte{0x0e}, std::byte{0x0f}, std::byte{0x10}, std::byte{0x11},
        std::byte{0x12}, std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17},
        std::byte{0x18}, std::byte{0x19}, std::byte{0x1a}, std::byte{0x1b}, std::byte{0x1c}, std::byte{0x1d},
        std::byte{0x1e}, std::byte{0x1f}, std::byte{0x20}, std::byte{0x21}, std::byte{0x22}, std::byte{0x23},
        std::byte{0x24}, std::byte{0x25}, std::byte{0x26}, std::byte{0x27}, std::byte{0x28}, std::byte{0x29},
        std::byte{0x2a}, std::byte{0x2b}, std::byte{0x2c}, std::byte{0x2d}, std::byte{0x2e}, std::byte{0x2f},
    };
    const auto key_id = KeyId::from_bytes(bytes);

    EXPECT_EQ(key_id.text(), "000102030405060708090A0B0C0D0E0F"
                             "101112131415161718191A1B1C1D1E1F"
                             "202122232425262728292A2B2C2D2E2F");
    std::ostringstream output;
    output << key_id;
    EXPECT_EQ(output.str(), "000102030405060708090A0B0C0D0E0F"
                            "101112131415161718191A1B1C1D1E1F"
                            "202122232425262728292A2B2C2D2E2F");
}

TEST(IdTypesTest, KeyIdValidatesFromBytesSizes) {
    EXPECT_NO_THROW(KeyId::from_bytes(std::vector<std::byte>(48)));
    EXPECT_THROW((void)KeyId::from_bytes(std::vector<std::byte>(47)), std::invalid_argument);
    EXPECT_THROW((void)KeyId::from_bytes(std::vector<std::byte>(49)), std::invalid_argument);
}

TEST(IdTypesTest, KeyIdValidatesWidthsAndHex) {
    EXPECT_NO_THROW(KeyId::parse(std::string(96, 'a')));

    const std::vector<std::string> invalid_values = {
        std::string(94, 'a'),
        std::string(98, 'a'),
        std::string(95, 'a'),
        std::string(95, 'a') + "g",
        std::string("0x") + std::string(94, 'a'),
        std::string(47, 'a') + "-" + std::string(48, 'a'),
        std::string(" ") + std::string(95, 'a'),
        std::string(95, 'a') + " ",
    };
    for (const auto& value : invalid_values) {
        EXPECT_THROW((void)KeyId::parse(value), std::invalid_argument);
    }
}

}  // namespace intel::dcap::poe::gen
