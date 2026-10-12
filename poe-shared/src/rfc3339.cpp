/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "rfc3339.h"

#include "format.h"

#include <regex>
#include <stdexcept>
#include <time.h>  // gmtime_r, strftime (POSIX, not in <ctime>)

namespace intel::dcap::poe::shared {

namespace {

[[nodiscard]] std::invalid_argument rfc3339_error(const std::string& s, const std::string& msg) {
    return std::invalid_argument(shared::format("Invalid RFC 3339 timestamp '{}': {}", s, msg));
}

[[nodiscard]] const std::regex& rfc3339_pattern() {
    static const std::regex pattern(
        R"(^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|z|[+-]\d{2}:\d{2})$)", std::regex::optimize);
    return pattern;
}

// The individual pieces captured out of an RFC 3339 timestamp string by the regex above,
// each still in raw string form (not yet parsed into numbers or validated for range).
struct Rfc3339Fields {
    std::string year;
    std::string month;
    std::string day;
    std::string hour;
    std::string minute;
    std::string second;
    std::string fraction;
    std::string offset;
};

// Matches s against the RFC 3339 grammar and splits it into its raw component fields.
// Throws std::invalid_argument if s does not have the required shape.
[[nodiscard]] Rfc3339Fields match_rfc3339(const std::string& s) {
    std::smatch match;
    if (!std::regex_match(s, match, rfc3339_pattern())) {
        throw rfc3339_error(s, "expected YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)");
    }
    return Rfc3339Fields{
        .year     = match[1],
        .month    = match[2],
        .day      = match[3],
        .hour     = match[4],
        .minute   = match[5],
        .second   = match[6],
        .fraction = match[7],
        .offset   = match[8],
    };
}

// Parses an already-matched "+HH:MM" / "-HH:MM" offset, returning the offset in minutes
// east of UTC (sign applied). Throws std::invalid_argument if the numeric ranges are
// out of bounds (the regex above only guarantees the shape, not the value ranges).
[[nodiscard]] int parse_offset_minutes(const std::string& s, const std::string& offset) {
    const bool negative = offset[0] == '-';
    const int hours     = (offset[1] - '0') * 10 + (offset[2] - '0');
    const int minutes   = (offset[4] - '0') * 10 + (offset[5] - '0');

    if (hours > 23 || minutes > 59) {
        throw rfc3339_error(s, "offset out of range (expected +/-00:00..23:59)");
    }

    // RFC 3339 reserves "-00:00" to mean "unknown local offset" (the true offset is
    // unspecified). Reject it explicitly rather than silently treating it as UTC,
    // which would produce an instant that may not be the one the caller intended.
    if (negative && hours == 0 && minutes == 0) {
        throw rfc3339_error(s, "\"-00:00\" (unknown local offset) is not supported");
    }

    const int total = hours * 60 + minutes;
    return negative ? -total : total;
}

}  // namespace

std::chrono::system_clock::time_point parse_rfc3339(const std::string& s) {
    const Rfc3339Fields fields = match_rfc3339(s);

    const int year  = std::stoi(fields.year);
    const int month = std::stoi(fields.month);
    const int day   = std::stoi(fields.day);
    const int hour  = std::stoi(fields.hour);
    const int min   = std::stoi(fields.minute);
    const int sec   = std::stoi(fields.second);
    // Fractional seconds (if present) are intentionally discarded; the returned time point
    // only has second resolution.

    const std::chrono::year_month_day ymd{std::chrono::year{year}, std::chrono::month{static_cast<unsigned>(month)},
                                          std::chrono::day{static_cast<unsigned>(day)}};
    if (!ymd.ok()) {
        throw rfc3339_error(s, "invalid calendar date (e.g. day out of range for month)");
    }

    if (hour > 23 || min > 59 || sec > 59) {
        throw rfc3339_error(s, "time field out of range (hour 00-23, minute/second 00-59)");
    }

    const int offset_minutes =
        (fields.offset == "Z" || fields.offset == "z") ? 0 : parse_offset_minutes(s, fields.offset);

    // Keep the calculation at second resolution until after the UTC offset is applied and
    // the result is checked against system_clock's range; converting earlier may overflow.
    const std::chrono::sys_seconds utc_tp = std::chrono::sys_days{ymd} + std::chrono::hours{hour} +
                                            std::chrono::minutes{min} + std::chrono::seconds{sec} -
                                            std::chrono::minutes{offset_minutes};

    const auto earliest_utc = std::chrono::ceil<std::chrono::seconds>(std::chrono::system_clock::time_point::min());
    const auto latest_utc   = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::time_point::max());

    if (utc_tp < earliest_utc || utc_tp > latest_utc) {
        throw rfc3339_error(s, "timestamp out of range for system_clock");
    }

    return std::chrono::system_clock::time_point{utc_tp};
}

std::string format_rfc3339(std::chrono::system_clock::time_point tp) {
    std::time_t t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm_buf;
    if (gmtime_r(&t, &tm_buf) == nullptr) {
        return "";
    }
    char buf[64];
    std::size_t len = std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    return std::string(buf, len);
}

}  // namespace intel::dcap::poe::shared
