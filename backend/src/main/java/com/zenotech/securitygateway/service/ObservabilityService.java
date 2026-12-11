package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.dto.InjectionType;
import com.zenotech.securitygateway.dto.SecretDetectionResult;
import com.zenotech.securitygateway.dto.SecretType;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import io.micrometer.observation.contextpropagation.ObservationThreadLocalAccessor;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * Central enterprise observability facade managing bounded-cardinality Prometheus metrics,
 * non-blocking OpenTelemetry/Micrometer {@link Observation} spans, dependency health gauges,
 * and safe structured MDC logging metadata.
 * <p>
 * Security invariant: Never accepts or records raw prompts, secrets, emails, JWT subjects,
 * JWT tokens, API keys, or authorization headers in metrics, spans, or logs.
 */
@Service
public class ObservabilityService {

    private static final String UNKNOWN = "unknown";

    private final MeterRegistry meterRegistry;
    private final ObservationRegistry observationRegistry;
    private final AtomicInteger redisUp = new AtomicInteger(1);
    private final AtomicInteger postgresUp = new AtomicInteger(1);

    @Autowired
    public ObservabilityService(MeterRegistry meterRegistry, ObservationRegistry observationRegistry) {
        this.meterRegistry = meterRegistry;
        this.observationRegistry = observationRegistry;
        registerDependencyGauges();
    }

    private ObservabilityService() {
        this.meterRegistry = new SimpleMeterRegistry();
        this.observationRegistry = ObservationRegistry.NOOP;
        registerDependencyGauges();
    }

    /**
     * Returns a non-Spring no-op instance for isolated unit tests.
     */
    public static ObservabilityService noop() {
        return new ObservabilityService();
    }

    private void registerDependencyGauges() {
        Gauge.builder("aegis.dependency.up", redisUp, AtomicInteger::get)
                .description("Dependency health status (1 = UP, 0 = DOWN)")
                .tag("dependency", "redis")
                .register(meterRegistry);

        Gauge.builder("aegis.dependency.up", postgresUp, AtomicInteger::get)
                .description("Dependency health status (1 = UP, 0 = DOWN)")
                .tag("dependency", "postgres")
                .register(meterRegistry);
    }

    public void recordAiRequestReceived() {
        Counter.builder("aegis.ai.requests")
                .description("Total incoming AI gateway requests")
                .tag("endpoint", "ai_chat")
                .register(meterRegistry)
                .increment();
    }

    public void recordAiRequestSuccess(String provider, boolean cacheHit) {
        Counter.builder("aegis.ai.requests.success")
                .description("Total successful AI gateway responses")
                .tag("provider", normalizeBounded(provider))
                .tag("cache_status", cacheHit ? "hit" : "miss")
                .register(meterRegistry)
                .increment();
    }

    public void recordSecretsDetected(SecretDetectionResult scanResult) {
        if (scanResult == null || !scanResult.hasDetections()) {
            return;
        }
        Counter.builder("aegis.security.secrets.detected.requests")
                .description("Requests containing at least one detected PII or secret pattern")
                .register(meterRegistry)
                .increment();

        for (SecretType type : scanResult.detectedTypes()) {
            Counter.builder("aegis.security.secrets.detected.items")
                    .description("Count of detected PII/secret categories across requests")
                    .tag("secret_type", type.name())
                    .register(meterRegistry)
                    .increment();
        }
    }

    public void recordPromptInjectionBlocked(InjectionType primaryCategory) {
        String category = primaryCategory != null ? primaryCategory.name() : UNKNOWN;
        Counter.builder("aegis.security.prompt_injection.blocked")
                .description("AI requests blocked due to suspected prompt injection")
                .tag("category", category)
                .register(meterRegistry)
                .increment();
    }

    public void recordRateLimitRejected(String reason) {
        Counter.builder("aegis.security.rate_limit.rejected")
                .description("AI requests rejected by rate limiting or fail-closed Redis state")
                .tag("reason", normalizeBounded(reason))
                .register(meterRegistry)
                .increment();
    }

    public void recordHttpError(int statusCode, String reason) {
        String family = (statusCode >= 500) ? "5xx" : "4xx";
        Counter.builder("aegis.http.errors")
                .description("HTTP 4xx/5xx error responses returned by the security gateway")
                .tag("status_family", family)
                .tag("status_code", String.valueOf(statusCode))
                .tag("reason", normalizeBounded(reason))
                .register(meterRegistry)
                .increment();
    }

    public void recordAiRequestDuration(long durationNanos, String outcome) {
        Timer.builder("aegis.ai.request.duration")
                .description("End-to-end processing latency for AI chat requests")
                .tag("outcome", normalizeBounded(outcome))
                .publishPercentileHistogram(true)
                .serviceLevelObjectives(
                        Duration.ofMillis(25),
                        Duration.ofMillis(100),
                        Duration.ofMillis(250),
                        Duration.ofMillis(500),
                        Duration.ofSeconds(1),
                        Duration.ofSeconds(3),
                        Duration.ofSeconds(10)
                )
                .register(meterRegistry)
                .record(Math.max(0L, durationNanos), TimeUnit.NANOSECONDS);
    }

    public void recordLlmProviderCall(String provider, long durationNanos, boolean success, String errorType) {
        String safeProvider = normalizeBounded(provider);
        Timer.builder("aegis.llm.provider.duration")
                .description("Upstream LLM provider latency")
                .tag("provider", safeProvider)
                .tag("outcome", success ? "success" : "failure")
                .publishPercentileHistogram(true)
                .serviceLevelObjectives(
                        Duration.ofMillis(50),
                        Duration.ofMillis(250),
                        Duration.ofMillis(500),
                        Duration.ofSeconds(1),
                        Duration.ofSeconds(3),
                        Duration.ofSeconds(10),
                        Duration.ofSeconds(15)
                )
                .register(meterRegistry)
                .record(Math.max(0L, durationNanos), TimeUnit.NANOSECONDS);

        if (!success) {
            Counter.builder("aegis.llm.provider.failures")
                    .description("External LLM provider failures")
                    .tag("provider", safeProvider)
                    .tag("error_type", normalizeBounded(errorType))
                    .register(meterRegistry)
                    .increment();
        }
    }

    public void recordCacheEvent(String result) {
        Counter.builder("aegis.ai.cache.events")
                .description("Redis AI response cache outcomes")
                .tag("result", normalizeBounded(result))
                .register(meterRegistry)
                .increment();
    }

    public void updateRedisConnectivity(boolean up) {
        redisUp.set(up ? 1 : 0);
    }

    public void updatePostgresConnectivity(boolean up) {
        postgresUp.set(up ? 1 : 0);
    }

    public int redisStatusValue() {
        return redisUp.get();
    }

    public int postgresStatusValue() {
        return postgresUp.get();
    }

    /**
     * Wraps a reactive {@link Mono} in a non-blocking Micrometer {@link Observation}
     * using strictly bounded safe metadata tags (never PII, secrets, or prompts).
     */
    public <T> Mono<T> observeMono(String spanName, Map<String, String> safeTags, Mono<T> source) {
        if (observationRegistry == ObservationRegistry.NOOP) {
            return source;
        }
        return Mono.deferContextual(ctx -> {
            Observation observation = Observation.createNotStarted(spanName, observationRegistry);
            ctx.getOrEmpty(ObservationThreadLocalAccessor.KEY)
                    .filter(Observation.class::isInstance)
                    .map(Observation.class::cast)
                    .ifPresent(observation::parentObservation);

            if (safeTags != null) {
                safeTags.forEach((k, v) -> observation.lowCardinalityKeyValue(k, normalizeBounded(v)));
            }
            observation.start();
            return source
                    .doOnError(observation::error)
                    .doFinally(signal -> observation.stop())
                    .contextWrite(c -> c.put(ObservationThreadLocalAccessor.KEY, observation));
        });
    }

    /**
     * Emits a safe structured INFO log with standard correlation/event/status MDC keys.
     */
    public void logSafeEvent(Logger targetLogger, String correlationId, String eventType, Integer httpStatus, String message) {
        try (MDC.MDCCloseable c1 = MDC.putCloseable("correlationId", correlationId != null ? correlationId : UNKNOWN);
             MDC.MDCCloseable c2 = MDC.putCloseable("eventType", eventType != null ? eventType : UNKNOWN);
             MDC.MDCCloseable c3 = MDC.putCloseable("httpStatus", httpStatus != null ? String.valueOf(httpStatus) : UNKNOWN)) {
            targetLogger.info(message);
        }
    }

    private String normalizeBounded(String value) {
        if (value == null || value.isBlank()) {
            return UNKNOWN;
        }
        String sanitized = value.trim().toLowerCase().replaceAll("[^a-z0-9_.-]", "_");
        return sanitized.length() > 48 ? sanitized.substring(0, 48) : sanitized;
    }
}
