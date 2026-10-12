/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <chrono>
#include <ctime>
#include <string>

namespace intel::dcap::poe::shared {

/**
 * Parse an RFC 3339 date-time string to a UTC time point.
 * Accepted format: "YYYY-MM-DDTHH:MM:SS[.fraction](Z|z|+HH:MM|-HH:MM)".
 * The 'T'/'t' date-time separator and 'Z'/'z' zulu marker are case-insensitive.
 * Fractional seconds (any number of digits) are accepted and discarded, since
 * the returned time point has only second resolution. A non-"Z" offset is
 * validated (00-23 hours, 00-59 minutes) and applied to convert to UTC. The
 * offset "-00:00" (RFC 3339's "unknown local offset") is rejected rather than
 * treated as UTC, since the true offset would be unspecified.
 * A bare "YYYY-MM-DD" date (with no time/offset) is NOT accepted.
 * This parser accepts a strict subset of the RFC 3339 grammar: leap seconds
 * (second == 60) are NOT accepted; second must be in 00-59.
 * Throws std::invalid_argument on bad input or if the UTC instant is outside
 * system_clock's representable range.
 */
std::chrono::system_clock::time_point parse_rfc3339(const std::string& s);

/**
 * Format a UTC time point as an RFC 3339 date-time string ("YYYY-MM-DDTHH:MM:SSZ").
 * Returns an empty string if the time point cannot be converted (should not happen
 * for any time point produced by parse_rfc3339 or std::chrono::system_clock::now()).
 */
std::string format_rfc3339(std::chrono::system_clock::time_point tp);

}  // namespace intel::dcap::poe::shared
