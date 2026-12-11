package com.zenotech.securitygateway.filter;

import com.zenotech.securitygateway.security.JwtIdentityExtractor;
import com.zenotech.securitygateway.service.ObservabilityService;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Top-level reactive {@link WebFilter} that creates root gateway request spans,
 * tracks end-to-end latency and HTTP 4xx/5xx error metrics, and writes safe
 * structured JSON access events without logging prompts, tokens, or PII.
 */
@Component
public class ObservabilityWebFilter implements WebFilter, Ordered {

    public static final String ATTR_ERROR_REASON = "aegis.error.reason";
    public static final String ATTR_OUTCOME = "aegis.request.outcome";
    private static final String AI_CHAT_PATH = "/api/v1/ai/chat";
    private static final Logger log = LoggerFactory.getLogger(ObservabilityWebFilter.class);

    private final ObservabilityService observabilityService;
    private final JwtIdentityExtractor identityExtractor;

    public ObservabilityWebFilter(
            ObservabilityService observabilityService,
            JwtIdentityExtractor identityExtractor
    ) {
        this.observabilityService = observabilityService;
        this.identityExtractor = identityExtractor;
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 1;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getPath().value();
        if (path.startsWith("/actuator")) {
            return chain.filter(exchange);
        }

        boolean isAiChat = HttpMethod.POST.equals(request.getMethod()) && AI_CHAT_PATH.equals(path);
        String correlationId = identityExtractor.resolveRequestId(request);
        long startNanos = System.nanoTime();

        if (isAiChat) {
            observabilityService.recordAiRequestReceived();
        }

        Mono<Void> pipeline = chain.filter(exchange)
                .doOnEach(signal -> {
                    if (!signal.isOnComplete() && !signal.isOnError()) {
                        return;
                    }
                    HttpStatusCode statusCode = exchange.getResponse().getStatusCode();
                    int code = statusCode != null ? statusCode.value() : 200;
                    long durationNanos = System.nanoTime() - startNanos;

                    if (code >= 400) {
                        String reason = resolveErrorReason(exchange, code);
                        observabilityService.recordHttpError(code, reason);
                    }
                    if (isAiChat) {
                        String outcome = resolveOutcome(exchange, code);
                        observabilityService.recordAiRequestDuration(durationNanos, outcome);
                    }

                    observabilityService.logSafeEvent(
                            log,
                            correlationId,
                            isAiChat ? "GATEWAY_AI_REQUEST" : "GATEWAY_HTTP_REQUEST",
                            code,
                            "Processed gateway request"
                    );
                });

        return observabilityService.observeMono(
                "gateway.request",
                Map.of("endpoint", isAiChat ? "ai_chat" : "other"),
                pipeline
        );
    }

    private String resolveErrorReason(ServerWebExchange exchange, int statusCode) {
        Object attr = exchange.getAttribute(ATTR_ERROR_REASON);
        if (attr instanceof String reason && !reason.isBlank()) {
            return reason;
        }
        return switch (statusCode) {
            case 401 -> "unauthorized";
            case 403 -> "forbidden";
            case 400 -> "bad_request";
            case 413 -> "payload_too_large";
            case 415 -> "unsupported_media_type";
            case 429 -> "rate_limited";
            case 502 -> "upstream_error";
            case 503 -> "service_unavailable";
            default -> "http_error";
        };
    }

    private String resolveOutcome(ServerWebExchange exchange, int statusCode) {
        Object attr = exchange.getAttribute(ATTR_OUTCOME);
        if (attr instanceof String outcome && !outcome.isBlank()) {
            return outcome;
        }
        if (statusCode < 400) {
            return "success";
        }
        if (statusCode == 403 || statusCode == 429) {
            return "blocked";
        }
        return statusCode >= 500 ? "error" : "rejected";
    }
}
