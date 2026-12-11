package com.zenotech.securitygateway.filter;

import com.zenotech.securitygateway.dto.RateLimitResult;
import com.zenotech.securitygateway.exception.AuditPersistenceException;
import com.zenotech.securitygateway.security.JwtIdentityExtractor;
import com.zenotech.securitygateway.service.AuditService;
import com.zenotech.securitygateway.service.ObservabilityService;
import com.zenotech.securitygateway.service.RateLimitService;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Reactive Spring Cloud Gateway {@link GlobalFilter} enforcing per-employee, per-tenant
 * rate limits on protected AI endpoints after JWT authentication and before payload scanning.
 * Implements fail-closed behavior if Redis is unavailable.
 */
@Component
public class RateLimitFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);
    private static final String PROTECTED_AI_PREFIX = "/api/v1/ai/";
    private static final int FILTER_ORDER = -20;

    private static final String HEADER_LIMIT = "X-RateLimit-Limit";
    private static final String HEADER_REMAINING = "X-RateLimit-Remaining";
    private static final String HEADER_RESET = "X-RateLimit-Reset";

    private final JwtIdentityExtractor identityExtractor;
    private final RateLimitService rateLimitService;
    private final AuditService auditService;
    private final GatewayErrorResponseWriter errorResponseWriter;
    private final ObservabilityService observabilityService;

    public RateLimitFilter(
            JwtIdentityExtractor identityExtractor,
            RateLimitService rateLimitService,
            AuditService auditService,
            GatewayErrorResponseWriter errorResponseWriter,
            ObservabilityService observabilityService
    ) {
        this.identityExtractor = identityExtractor;
        this.rateLimitService = rateLimitService;
        this.auditService = auditService;
        this.errorResponseWriter = errorResponseWriter;
        this.observabilityService = observabilityService;
    }

    @Override
    public int getOrder() {
        return FILTER_ORDER;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getPath().value();
        if (!path.startsWith(PROTECTED_AI_PREFIX)) {
            return chain.filter(exchange);
        }

        return identityExtractor.extractFromExchange(exchange)
                .map(Optional::of)
                .onErrorResume(IllegalStateException.class, ex -> Mono.just(Optional.empty()))
                .flatMap(optionalIdentity -> {
                    if (optionalIdentity.isEmpty()) {
                        return failClosedUnauthorized(exchange, path);
                    }
                    JwtIdentityExtractor.AuthenticatedIdentity identity = optionalIdentity.get();
                    String requestId = identityExtractor.resolveRequestId(exchange.getRequest());
                    Mono<Optional<RateLimitResult>> checkMono = rateLimitService
                            .checkRateLimit(identity.tenantId(), identity.employeeId())
                            .map(result -> {
                                observabilityService.updateRedisConnectivity(true);
                                return Optional.of(result);
                            })
                            .onErrorResume(ex -> {
                                observabilityService.updateRedisConnectivity(false);
                                observabilityService.recordRateLimitRejected("redis_unavailable");
                                exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "redis_unavailable");
                                log.error("Rate limiting failed closed because Redis is unavailable: reason={}",
                                        ex.getClass().getSimpleName());
                                return Mono.just(Optional.empty());
                            });

                    return observabilityService.observeMono(
                                    "gateway.rate_limit",
                                    Map.of("endpoint", "ai_chat"),
                                    checkMono
                            )
                            .flatMap(optionalResult -> {
                                if (optionalResult.isEmpty()) {
                                    return failClosedOnRedisUnavailable(exchange, path);
                                }
                                return handleRateLimitDecision(exchange, chain, identity, requestId, optionalResult.get());
                            });
                });
    }

    private Mono<Void> handleRateLimitDecision(
            ServerWebExchange exchange,
            GatewayFilterChain chain,
            JwtIdentityExtractor.AuthenticatedIdentity identity,
            String requestId,
            RateLimitResult result
    ) {
        HttpHeaders responseHeaders = exchange.getResponse().getHeaders();
        responseHeaders.set(HEADER_LIMIT, String.valueOf(result.limit()));
        responseHeaders.set(HEADER_REMAINING, String.valueOf(result.remaining()));
        responseHeaders.set(HEADER_RESET, String.valueOf(result.resetEpochSeconds()));

        if (!result.allowed()) {
            observabilityService.recordRateLimitRejected("exceeded");
            exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "rate_limited");
            return auditService.recordRateLimitExceeded(requestId, identity.employeeId(), identity.tenantId())
                    .then(Mono.defer(() -> {
                        responseHeaders.set(HttpHeaders.RETRY_AFTER, String.valueOf(result.retryAfterSeconds()));
                        Map<String, Object> errorBody = new LinkedHashMap<>();
                        errorBody.put("status", HttpStatus.TOO_MANY_REQUESTS.value());
                        errorBody.put("error", HttpStatus.TOO_MANY_REQUESTS.getReasonPhrase());
                        errorBody.put("message", "Rate limit exceeded. Maximum requests per window reached.");
                        errorBody.put("requestId", requestId);
                        errorBody.put("path", exchange.getRequest().getPath().value());
                        return errorResponseWriter.writeJsonError(exchange, HttpStatus.TOO_MANY_REQUESTS, errorBody);
                    }))
                    .onErrorResume(AuditPersistenceException.class, ex ->
                            failClosedOnAuditUnavailable(exchange, exchange.getRequest().getPath().value()));
        }

        return chain.filter(exchange);
    }

    private Mono<Void> failClosedOnAuditUnavailable(ServerWebExchange exchange, String path) {
        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("status", HttpStatus.SERVICE_UNAVAILABLE.value());
        errorBody.put("error", HttpStatus.SERVICE_UNAVAILABLE.getReasonPhrase());
        errorBody.put("message", "Audit service unavailable. Request rejected fail-closed.");
        errorBody.put("path", path);
        return errorResponseWriter.writeJsonError(exchange, HttpStatus.SERVICE_UNAVAILABLE, errorBody);
    }

    private Mono<Void> failClosedOnRedisUnavailable(
            ServerWebExchange exchange,
            String path
    ) {
        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("status", HttpStatus.SERVICE_UNAVAILABLE.value());
        errorBody.put("error", HttpStatus.SERVICE_UNAVAILABLE.getReasonPhrase());
        errorBody.put("message", "Rate limiting service unavailable. Request rejected fail-closed.");
        errorBody.put("path", path);
        return errorResponseWriter.writeJsonError(exchange, HttpStatus.SERVICE_UNAVAILABLE, errorBody);
    }

    private Mono<Void> failClosedUnauthorized(ServerWebExchange exchange, String path) {
        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("status", HttpStatus.UNAUTHORIZED.value());
        errorBody.put("error", HttpStatus.UNAUTHORIZED.getReasonPhrase());
        errorBody.put("message", "Authenticated employee identity is required.");
        errorBody.put("path", path);
        return errorResponseWriter.writeJsonError(exchange, HttpStatus.UNAUTHORIZED, errorBody);
    }
}
