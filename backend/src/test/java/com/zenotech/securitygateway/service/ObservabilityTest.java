package com.zenotech.securitygateway.service;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.zenotech.securitygateway.dto.InjectionType;
import com.zenotech.securitygateway.dto.SecretDetectionResult;
import com.zenotech.securitygateway.dto.SecretType;
import io.micrometer.core.instrument.Meter;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationHandler;
import io.micrometer.observation.ObservationRegistry;
import io.micrometer.prometheusmetrics.PrometheusConfig;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * Verifies bounded Prometheus metric cardinality, OpenTelemetry/Micrometer reactive spans,
 * dependency connectivity gauges, and safe structured MDC logging metadata.
 */
class ObservabilityTest {

    private static final Set<String> FORBIDDEN_LABEL_KEYS = Set.of(
            "prompt", "email", "subject", "employeeid", "employee_id", "tenantid", "tenant_id",
            "password", "apikey", "api_key", "authorization", "jwt", "token"
    );

    @Test
    void shouldExposeAllRequiredPrometheusMetricsWithBoundedLabelsAndNoSensitiveTags() {
        PrometheusMeterRegistry registry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
        ObservabilityService observability = new ObservabilityService(registry, ObservationRegistry.NOOP);

        observability.recordAiRequestReceived();
        observability.recordAiRequestSuccess("gemini", false);
        observability.recordAiRequestSuccess("gemini", true);
        observability.recordSecretsDetected(new SecretDetectionResult(
                "[REDACTED_AWS_KEY] [REDACTED_EMAIL]",
                2,
                EnumSet.of(SecretType.AWS_KEY, SecretType.EMAIL)
        ));
        observability.recordPromptInjectionBlocked(InjectionType.INSTRUCTION_OVERRIDE);
        observability.recordRateLimitRejected("exceeded");
        observability.recordHttpError(403, "prompt_injection");
        observability.recordAiRequestDuration(25_000_000L, "success");
        observability.recordLlmProviderCall("gemini", 120_000_000L, true, null);
        observability.recordLlmProviderCall("groq", 40_000_000L, false, "timeout");
        observability.recordCacheEvent("hit");
        observability.recordCacheEvent("miss");
        observability.updateRedisConnectivity(true);
        observability.updatePostgresConnectivity(false);

        String scrapePayload = registry.scrape();
        assertThat(scrapePayload)
                .contains("aegis_ai_requests_total")
                .contains("aegis_ai_requests_success_total")
                .contains("aegis_security_prompt_injection_blocked_total")
                .contains("aegis_security_secrets_detected_requests_total")
                .contains("aegis_security_secrets_detected_items_total")
                .contains("aegis_security_rate_limit_rejected_total")
                .contains("aegis_http_errors_total")
                .contains("aegis_ai_request_duration_seconds")
                .contains("aegis_llm_provider_duration_seconds")
                .contains("aegis_llm_provider_failures_total")
                .contains("aegis_ai_cache_events_total")
                .contains("aegis_dependency_up{dependency=\"redis\"} 1.0")
                .contains("aegis_dependency_up{dependency=\"postgres\"} 0.0");

        for (Meter meter : registry.getMeters()) {
            meter.getId().getTags().forEach(tag -> {
                assertThat(FORBIDDEN_LABEL_KEYS).doesNotContain(tag.getKey().toLowerCase());
                assertThat(tag.getValue()).doesNotContain("@").doesNotContain("AKIA");
            });
        }
    }

    @Test
    void shouldCreateReactiveObservationSpansWithoutAttachingSensitiveTags() {
        PrometheusMeterRegistry registry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
        ObservationRegistry observationRegistry = ObservationRegistry.create();
        List<Observation.Context> recordedContexts = new ArrayList<>();
        observationRegistry.observationConfig().observationHandler(new ObservationHandler<Observation.Context>() {
            @Override
            public boolean supportsContext(Observation.Context context) {
                return true;
            }

            @Override
            public void onStop(Observation.Context context) {
                recordedContexts.add(context);
            }
        });

        ObservabilityService observability = new ObservabilityService(registry, observationRegistry);

        Mono<String> pipeline = observability.observeMono(
                "gateway.request",
                Map.of("endpoint", "ai_chat"),
                observability.observeMono(
                        "gateway.pii_scan",
                        Map.of("stage", "secret_redaction"),
                        Mono.just("ok")
                )
        );

        StepVerifier.create(pipeline)
                .expectNext("ok")
                .verifyComplete();

        assertThat(recordedContexts).hasSize(2);
        assertThat(recordedContexts)
                .extracting(Observation.Context::getName)
                .containsExactlyInAnyOrder("gateway.request", "gateway.pii_scan");

        for (Observation.Context ctx : recordedContexts) {
            ctx.getLowCardinalityKeyValues().forEach(kv ->
                    assertThat(FORBIDDEN_LABEL_KEYS).doesNotContain(kv.getKey().toLowerCase()));
        }
    }

    @Test
    void shouldAttachSafeStructuredMdcFieldsWithoutSensitiveData() {
        PrometheusMeterRegistry registry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
        ObservabilityService observability = new ObservabilityService(registry, ObservationRegistry.NOOP);

        Logger logger = (Logger) LoggerFactory.getLogger("com.zenotech.securitygateway.observability.test");
        logger.setLevel(Level.INFO);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);

        try {
            observability.logSafeEvent(logger, "req-corr-123", "GATEWAY_AI_REQUEST", 200, "Processed gateway request");
        } finally {
            logger.detachAppender(appender);
            appender.stop();
        }

        assertThat(appender.list).hasSize(1);
        ILoggingEvent event = appender.list.get(0);
        assertThat(event.getMDCPropertyMap())
                .containsEntry("correlationId", "req-corr-123")
                .containsEntry("eventType", "GATEWAY_AI_REQUEST")
                .containsEntry("httpStatus", "200");
    }
}
