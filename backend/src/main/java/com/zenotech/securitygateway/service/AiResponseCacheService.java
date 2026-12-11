package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.config.CacheConfiguration;
import com.zenotech.securitygateway.dto.CacheKeyInput;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * Reusable reactive Redis cache service for sanitized, tenant- and
 * employee-isolated AI responses.
 * Never logs prompts or cached payloads, and refuses to cache errors or
 * security-blocked requests.
 */
@Service
public class AiResponseCacheService {

    private static final Logger log = LoggerFactory.getLogger(AiResponseCacheService.class);

    private final ReactiveRedisTemplate<String, String> reactiveRedisTemplate;
    private final CacheKeyGenerator cacheKeyGenerator;
    private final CacheConfiguration cacheConfiguration;
    private final ObservabilityService observabilityService;
    private final GatewayMetrics gatewayMetrics;
    private final GatewayTracing gatewayTracing;

    public AiResponseCacheService(
            ReactiveRedisTemplate<String, String> reactiveRedisTemplate,
            CacheKeyGenerator cacheKeyGenerator,
            CacheConfiguration cacheConfiguration) {
        this(
                reactiveRedisTemplate,
                cacheKeyGenerator,
                cacheConfiguration,
                GatewayMetrics.noop(),
                GatewayTracing.noop());
    }

    @Autowired
    public AiResponseCacheService(
            ReactiveRedisTemplate<String, String> reactiveRedisTemplate,
            CacheKeyGenerator cacheKeyGenerator,
            CacheConfiguration cacheConfiguration,
            GatewayMetrics gatewayMetrics,
            GatewayTracing gatewayTracing) {
        this(reactiveRedisTemplate, cacheKeyGenerator, cacheConfiguration, ObservabilityService.noop());
    }

    @Autowired
    public AiResponseCacheService(
            ReactiveRedisTemplate<String, String> reactiveRedisTemplate,
            CacheKeyGenerator cacheKeyGenerator,
            CacheConfiguration cacheConfiguration,
            ObservabilityService observabilityService
    ) {
        this.reactiveRedisTemplate = reactiveRedisTemplate;
        this.cacheKeyGenerator = cacheKeyGenerator;
        this.cacheConfiguration = cacheConfiguration;
        this.observabilityService = observabilityService;
        this.gatewayMetrics = gatewayMetrics;
        this.gatewayTracing = gatewayTracing;
    }

    /**
     * Looks up a cached response for the given tenant, employee, model context, and
     * sanitized prompt.
     *
     * @param input cache lookup context containing only sanitized prompt text
     * @return {@link Mono} emitting the cached JSON response, or
     *         {@link Mono#empty()} on miss/disabled
     */
    public Mono<String> getCachedResponse(CacheKeyInput input) {
        if (!cacheConfiguration.enabled()) {
            observabilityService.recordCacheEvent("disabled");
            gatewayMetrics.recordCacheLookup("disabled");
            return Mono.empty();
        }

        String cacheKey = cacheKeyGenerator.generateKey(input);
        AtomicBoolean hitRecorded = new AtomicBoolean(false);
        Mono<String> lookup = reactiveRedisTemplate.opsForValue()
                .get(cacheKey)
                .doOnNext(ignored -> {
                    hitRecorded.set(true);
                    observabilityService.updateRedisConnectivity(true);
                    observabilityService.recordCacheEvent("hit");
                    log.debug("AI response cache hit for key={}", cacheKey);
                })
                .doOnSuccess(value -> {
                    if (value == null && !hitRecorded.get()) {
                        observabilityService.updateRedisConnectivity(true);
                        observabilityService.recordCacheEvent("miss");
                    }
                })
                .onErrorResume(ex -> {
                    observabilityService.updateRedisConnectivity(false);
                    observabilityService.recordCacheEvent("error");
                    gatewayMetrics.recordCacheLookup("error");
                    gatewayMetrics.updateRedisHealth(false);
                    log.warn("AI response cache lookup failed: reason={}", ex.getClass().getSimpleName());
                    return Mono.empty();
                }));

        return observabilityService.observeMono(
                "gateway.cache_lookup",
                Map.of("provider", input.provider()),
                lookup
        );
    }

    /**
     * Stores a non-error, security-approved response in Redis with the configured
     * TTL.
     *
     * @param input           cache key context (sanitized prompt only)
     * @param responsePayload serialized response payload
     * @param isError         whether the upstream/processing result was an error
     * @param securityBlocked whether the request was blocked by security controls
     * @return {@link Mono} emitting {@code true} if cached, {@code false} if
     *         skipped or disabled
     */
    public Mono<Boolean> cacheResponse(
            CacheKeyInput input,
            String responsePayload,
            boolean isError,
            boolean securityBlocked) {
        if (!cacheConfiguration.enabled()
                || isError
                || securityBlocked
                || responsePayload == null
                || responsePayload.isBlank()) {
            return Mono.just(false);
        }

        String cacheKey = cacheKeyGenerator.generateKey(input);
        return reactiveRedisTemplate.opsForValue()
                .set(cacheKey, responsePayload, cacheConfiguration.ttl())
                .defaultIfEmpty(false)
                .onErrorResume(ex -> {
                    log.warn("AI response cache write failed: reason={}", ex.getClass().getSimpleName());
                    return Mono.just(false);
                });
    }

    /**
     * Convenience overload for storing a valid, approved response payload.
     *
     * @param input           cache key context (sanitized prompt only)
     * @param responsePayload serialized response payload
     * @return {@link Mono} emitting {@code true} if cached
     */
    public Mono<Boolean> cacheResponse(CacheKeyInput input, String responsePayload) {
        return cacheResponse(input, responsePayload, false, false);
    }
}
