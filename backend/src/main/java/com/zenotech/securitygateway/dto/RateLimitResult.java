package com.zenotech.securitygateway.dto;

/**
 * Outcome of an atomic sliding-window rate-limit check for an authenticated employee and tenant.
 *
 * @param allowed           {@code true} if the request is permitted within the quota
 * @param limit             maximum requests allowed per rolling window
 * @param remaining         remaining requests allowed in the current window
 * @param resetEpochSeconds UTC epoch seconds when the oldest request slot expires
 * @param retryAfterSeconds suggested wait duration in seconds when rate limited
 */
public record RateLimitResult(
        boolean allowed,
        int limit,
        int remaining,
        long resetEpochSeconds,
        long retryAfterSeconds
) {
}
