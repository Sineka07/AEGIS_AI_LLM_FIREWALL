package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.config.RateLimitProperties;
import com.zenotech.securitygateway.dto.RateLimitResult;
import java.time.Clock;
import java.util.Collections;
import java.util.UUID;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * Reactive Redis-backed sliding-window rate limiter isolated per tenant and employee.
 * Uses an atomic Lua script to eliminate race conditions across concurrent requests.
 */
@Service
public class RateLimitService {

    private static final String KEY_PREFIX = "rate_limit:";

    private final ReactiveRedisTemplate<String, String> reactiveRedisTemplate;
    private final RedisScript<String> rateLimitScript;
    private final RateLimitProperties properties;
    private final Clock clock;

    public RateLimitService(
            ReactiveRedisTemplate<String, String> reactiveRedisTemplate,
            RedisScript<String> rateLimitScript,
            RateLimitProperties properties,
            Clock clock
    ) {
        this.reactiveRedisTemplate = reactiveRedisTemplate;
        this.rateLimitScript = rateLimitScript;
        this.properties = properties;
        this.clock = clock;
    }

    /**
     * Atomically evaluates and records a request against the tenant+employee rolling quota.
     *
     * @param tenantId   verified tenant identifier from JWT claims
     * @param employeeId verified employee identifier from JWT {@code sub} claim
     * @return {@link Mono} emitting {@link RateLimitResult}, or an error signal if Redis is unavailable
     */
    public Mono<RateLimitResult> checkRateLimit(String tenantId, String employeeId) {
        if (tenantId == null || tenantId.isBlank() || employeeId == null || employeeId.isBlank()) {
            return Mono.error(new IllegalArgumentException("Tenant ID and Employee ID are required for rate limiting."));
        }

        String redisKey = KEY_PREFIX + sanitizeSegment(tenantId) + ":" + sanitizeSegment(employeeId);
        long nowMs = clock.millis();
        long windowMs = properties.windowSeconds() * 1000L;
        int maxRequests = properties.maxRequests();
        String memberId = nowMs + ":" + UUID.randomUUID();

        return reactiveRedisTemplate.execute(
                        rateLimitScript,
                        Collections.singletonList(redisKey),
                        String.valueOf(nowMs),
                        String.valueOf(windowMs),
                        String.valueOf(maxRequests),
                        memberId
                )
                .next()
                .switchIfEmpty(Mono.error(new IllegalStateException("Rate limit Lua script returned no result.")))
                .map(raw -> parseResult(raw, maxRequests, nowMs));
    }

    private RateLimitResult parseResult(String raw, int limit, long nowMs) {
        String[] parts = raw.split(":");
        if (parts.length != 3) {
            throw new IllegalStateException("Unexpected rate limit script payload.");
        }
        boolean allowed = "1".equals(parts[0]);
        int remaining = Integer.parseInt(parts[1]);
        long resetMs = (long) Double.parseDouble(parts[2]);
        long resetEpochSeconds = Math.ceilDiv(resetMs, 1000L);
        long retryAfterSeconds = allowed
                ? 0L
                : Math.max(1L, Math.ceilDiv(Math.max(0L, resetMs - nowMs), 1000L));
        return new RateLimitResult(allowed, limit, remaining, resetEpochSeconds, retryAfterSeconds);
    }

    private String sanitizeSegment(String segment) {
        return segment.trim().replace(':', '_');
    }
}
