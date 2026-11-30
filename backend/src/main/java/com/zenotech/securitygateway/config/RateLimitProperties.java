package com.zenotech.securitygateway.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for Redis-backed sliding-window rate limiting.
 *
 * @param maxRequests   maximum requests permitted per employee/tenant within the rolling window
 * @param windowSeconds rolling window duration in seconds
 */
@ConfigurationProperties(prefix = "gateway.rate-limit")
public record RateLimitProperties(
        int maxRequests,
        long windowSeconds
) {
    public RateLimitProperties {
        if (maxRequests <= 0) {
            maxRequests = 10;
        }
        if (windowSeconds <= 0) {
            windowSeconds = 60;
        }
    }
}
