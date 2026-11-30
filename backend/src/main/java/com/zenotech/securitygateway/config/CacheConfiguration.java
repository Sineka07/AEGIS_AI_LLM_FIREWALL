package com.zenotech.securitygateway.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties governing reactive AI response caching in Redis.
 *
 * @param enabled    master toggle allowing response caching to be disabled via configuration
 * @param ttlSeconds cache time-to-live in seconds
 * @param keyPrefix  namespace prefix prepended to generated SHA-256 cache keys
 */
@ConfigurationProperties(prefix = "gateway.cache")
public record CacheConfiguration(
        boolean enabled,
        long ttlSeconds,
        String keyPrefix
) {
    public CacheConfiguration {
        if (ttlSeconds <= 0) {
            ttlSeconds = 300;
        }
        if (keyPrefix == null || keyPrefix.isBlank()) {
            keyPrefix = "ai:cache:";
        }
    }

    /**
     * Returns the configured cache expiration duration.
     *
     * @return non-zero {@link Duration} TTL
     */
    public Duration ttl() {
        return Duration.ofSeconds(ttlSeconds);
    }
}
