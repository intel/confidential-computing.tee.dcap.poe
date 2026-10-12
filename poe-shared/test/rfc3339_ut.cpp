/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "rfc3339.h"

#include <gtest/gtest.h>

#include <chrono>
#include <stdexcept>

namespace intel::dcap::poe::shared {

namespace {

std::chrono::system_clock::time_point utc(int year, unsigned month, unsigned day, int hour, int minute, int second) {
    return std::chrono::sys_days{std::chrono::year{year} / std::chrono::month{month} / std::chrono::day{day}} +
           std::chrono::hours{hour} + std::chrono::minutes{minute} + std::chrono::seconds{second};
}

}  // namespace

TEST(ParseRfc3339Test, BareDateOnly_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-02-28"), std::invalid_argument);
}

TEST(ParseRfc3339Test, ValidDateTimeWithZ_Accepted) {
    EXPECT_NO_THROW(parse_rfc3339("2026-02-28T12:34:56Z"));
}

TEST(ParseRfc3339Test, LowercaseSeparatorAndZulu_Accepted) {
    const auto expected = utc(2026, 2, 28, 12, 34, 56);
    EXPECT_EQ(parse_rfc3339("2026-02-28t12:34:56z"), expected);
    EXPECT_EQ(parse_rfc3339("2026-02-28T12:34:56Z"), expected);
}

TEST(ParseRfc3339Test, MissingOffset_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-02-28T12:34:56"), std::invalid_argument);
}

TEST(ParseRfc3339Test, PositiveOffset_ConvertedToUtc) {
    // 02:00 at +02:00 is 00:00Z.
    EXPECT_EQ(parse_rfc3339("2026-01-01T02:00:00+02:00"), utc(2026, 1, 1, 0, 0, 0));
}

TEST(ParseRfc3339Test, NegativeOffset_ConvertedToUtc) {
    // 22:00 at -05:00 is 03:00Z the next day.
    EXPECT_EQ(parse_rfc3339("2026-01-01T22:00:00-05:00"), utc(2026, 1, 2, 3, 0, 0));
}

TEST(ParseRfc3339Test, PositiveOffsetWithMinutes_ConvertedToUtc) {
    // 12:30 at +05:30 is 07:00Z.
    EXPECT_EQ(parse_rfc3339("2026-01-01T12:30:00+05:30"), utc(2026, 1, 1, 7, 0, 0));
}

TEST(ParseRfc3339Test, ZeroOffset_SameAsZ) {
    EXPECT_EQ(parse_rfc3339("2026-01-01T00:00:00+00:00"), utc(2026, 1, 1, 0, 0, 0));
}

TEST(ParseRfc3339Test, NegativeZeroOffset_Throws) {
    // "-00:00" means "unknown local offset" per RFC 3339 and must not be
    // silently treated as UTC.
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:00-00:00"), std::invalid_argument);
}

TEST(ParseRfc3339Test, OffsetHours24_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:00+24:00"), std::invalid_argument);
}

TEST(ParseRfc3339Test, OffsetMinutes60_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:00+00:60"), std::invalid_argument);
}

TEST(ParseRfc3339Test, OffsetMissingColon_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:00+0200"), std::invalid_argument);
}

TEST(ParseRfc3339Test, OffsetNonNumeric_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:00+aa:00"), std::invalid_argument);
}

TEST(ParseRfc3339Test, FractionalSecondsWithZ_AcceptedAndDiscarded) {
    EXPECT_EQ(parse_rfc3339("2026-01-01T00:00:00.123456Z"), utc(2026, 1, 1, 0, 0, 0));
}

TEST(ParseRfc3339Test, FractionalSecondsWithOffset_AcceptedAndDiscarded) {
    EXPECT_EQ(parse_rfc3339("2026-01-01T02:00:00.999+02:00"), utc(2026, 1, 1, 0, 0, 0));
}

TEST(ParseRfc3339Test, FractionalSecondsWithNoDigits_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:00.Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, LeapYearFeb29_Accepted) {
    EXPECT_NO_THROW(parse_rfc3339("2024-02-29T00:00:00Z"));
}

TEST(ParseRfc3339Test, TimestampOutsideSystemClockRange_Throws) {
    EXPECT_THROW(parse_rfc3339("0001-01-01T00:00:00Z"), std::invalid_argument);
    EXPECT_THROW(parse_rfc3339("2825-01-01T00:00:00Z"), std::invalid_argument);
    EXPECT_THROW(parse_rfc3339("9999-12-31T23:59:59Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, WholeSecondSystemClockBounds_Accepted) {
    const auto earliest = std::chrono::system_clock::time_point{
        std::chrono::ceil<std::chrono::seconds>(std::chrono::system_clock::time_point::min())};
    const auto latest = std::chrono::system_clock::time_point{
        std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::time_point::max())};

    const auto earliest_text = format_rfc3339(earliest);
    const auto latest_text   = format_rfc3339(latest);

    EXPECT_EQ(parse_rfc3339(earliest_text), earliest);
    EXPECT_EQ(parse_rfc3339(latest_text), latest);
}

TEST(ParseRfc3339Test, NonLeapYearFeb29_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-02-29T00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, Feb31_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-02-31T00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, Month13_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-13-01T00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, Month00_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-00-15T00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, Day00_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-00T00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, AprilDay31_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-04-31T00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, MalformedString_Throws) {
    EXPECT_THROW(parse_rfc3339("not-a-date"), std::invalid_argument);
}

TEST(ParseRfc3339Test, WrongSeparator_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01X00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, TrailingGarbage_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:00Zgarbage"), std::invalid_argument);
}

TEST(ParseRfc3339Test, TooShort_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00"), std::invalid_argument);
}

TEST(ParseRfc3339Test, LeapSecond60_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:60Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, LeapSecond61_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:61Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, NonZeroPaddedHour_Throws) {
    // RFC 3339 mandates fixed-width fields; strptime alone would accept this.
    EXPECT_THROW(parse_rfc3339("2026-01-01T0:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, NonZeroPaddedMonth_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-1-01T00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, NonZeroPaddedDay_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-1T00:00:00Z"), std::invalid_argument);
}

TEST(ParseRfc3339Test, NonZeroPaddedMinuteOrSecond_Throws) {
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:0:00Z"), std::invalid_argument);
    EXPECT_THROW(parse_rfc3339("2026-01-01T00:00:0Z"), std::invalid_argument);
}

TEST(FormatRfc3339Test, Epoch_FormatsAsUnixEpoch) {
    EXPECT_EQ(format_rfc3339(std::chrono::system_clock::time_point{}), "1970-01-01T00:00:00Z");
}

TEST(FormatRfc3339Test, KnownDate_FormatsWithZ) {
    const auto tp = parse_rfc3339("2026-03-15T08:09:10Z");
    EXPECT_EQ(format_rfc3339(tp), "2026-03-15T08:09:10Z");
}

}  // namespace intel::dcap::poe::shared
