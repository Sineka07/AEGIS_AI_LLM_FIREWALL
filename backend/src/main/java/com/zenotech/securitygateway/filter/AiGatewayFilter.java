package com.zenotech.securitygateway.filter;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import com.zenotech.securitygateway.dto.AiRequest;
import com.zenotech.securitygateway.dto.CacheKeyInput;
import com.zenotech.securitygateway.dto.InjectionDetectionResult;
import com.zenotech.securitygateway.dto.LlmRequest;
import com.zenotech.securitygateway.dto.LlmResponse;
import com.zenotech.securitygateway.dto.SecretDetectionResult;
import com.zenotech.securitygateway.exception.AuditPersistenceException;
import com.zenotech.securitygateway.exception.LlmExceptionHandler;
import com.zenotech.securitygateway.exception.LlmProviderException;
import com.zenotech.securitygateway.security.JwtIdentityExtractor;
import com.zenotech.securitygateway.service.AiResponseCacheService;
import com.zenotech.securitygateway.service.AuditService;
import com.zenotech.securitygateway.service.LlmService;
import com.zenotech.securitygateway.service.ObservabilityService;
import com.zenotech.securitygateway.service.PromptInjectionService;
import com.zenotech.securitygateway.service.SecretScannerService;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Reactive Spring Cloud Gateway {@link GlobalFilter} orchestrating the AI request pipeline:
 * secret redaction, prompt injection detection, Redis response caching, external LLM execution,
 * safe audit logging, and normalized JSON response delivery.
 */
@Component
public class AiGatewayFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(AiGatewayFilter.class);
    private static final String AI_CHAT_PATH = "/api/v1/ai/chat";
    private static final String CACHE_STATUS_HEADER = "X-Cache";
    private static final int FILTER_ORDER = -10;

    private final SecretScannerService secretScannerService;
    private final PromptInjectionService promptInjectionService;
    private final AiResponseCacheService responseCacheService;
    private final LlmService llmService;
    private final AuditService auditService;
    private final ObservabilityService observabilityService;
    private final JwtIdentityExtractor identityExtractor;
    private final GatewayErrorResponseWriter errorResponseWriter;
    private final LlmExceptionHandler llmExceptionHandler;
    private final ObjectMapper objectMapper;
    private final ObjectReader aiRequestReader;
    private final Validator validator;
    private final String defaultModelConfig;
    private final String systemPromptVersion;
    private final int maxRequestBytes;

    public AiGatewayFilter(
            SecretScannerService secretScannerService,
            PromptInjectionService promptInjectionService,
            AiResponseCacheService responseCacheService,
            LlmService llmService,
            AuditService auditService,
            ObservabilityService observabilityService,
            JwtIdentityExtractor identityExtractor,
            GatewayErrorResponseWriter errorResponseWriter,
            LlmExceptionHandler llmExceptionHandler,
            ObjectMapper objectMapper,
            Validator validator,
            @Value("${gateway.ai.default-model-config:temperature=0.2}") String defaultModelConfig,
            @Value("${gateway.ai.system-prompt-version:v1}") String systemPromptVersion,
            @Value("${gateway.ai.max-request-bytes:65536}") int maxRequestBytes
    ) {
        this.secretScannerService = secretScannerService;
        this.promptInjectionService = promptInjectionService;
        this.responseCacheService = responseCacheService;
        this.llmService = llmService;
        this.auditService = auditService;
        this.observabilityService = observabilityService;
        this.identityExtractor = identityExtractor;
        this.errorResponseWriter = errorResponseWriter;
        this.llmExceptionHandler = llmExceptionHandler;
        this.objectMapper = objectMapper;
        this.aiRequestReader = objectMapper.readerFor(AiRequest.class)
                .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
        this.validator = validator;
        this.defaultModelConfig = defaultModelConfig;
        this.systemPromptVersion = systemPromptVersion;
        this.maxRequestBytes = maxRequestBytes;
    }

    @Override
    public int getOrder() {
        return FILTER_ORDER;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        if (!HttpMethod.POST.equals(request.getMethod())
                || !AI_CHAT_PATH.equals(request.getPath().value())) {
            return chain.filter(exchange);
        }

        String requestId = identityExtractor.resolveRequestId(request);
        return identityExtractor.extractFromExchange(exchange)
                .flatMap(identity -> {
                    MediaType contentType = request.getHeaders().getContentType();
                    if (contentType == null || !MediaType.APPLICATION_JSON.isCompatibleWith(contentType)) {
                        exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "unsupported_media_type");
                        return auditService.recordRequestRejected(requestId, identity.employeeId(), identity.tenantId())
                                .then(writeUnsupportedMediaType(exchange));
                    }

                    long contentLength = request.getHeaders().getContentLength();
                    if (contentLength > maxRequestBytes) {
                        exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "payload_too_large");
                        return auditService.recordRequestRejected(requestId, identity.employeeId(), identity.tenantId())
                                .then(writePayloadTooLarge(exchange));
                    }

                    return DataBufferUtils.join(request.getBody(), maxRequestBytes)
                            .switchIfEmpty(Mono.error(new InvalidAiRequestException("Request body is required.")))
                            .flatMap(dataBuffer -> {
                                byte[] rawBytes = readAndRelease(dataBuffer);
                                if (rawBytes.length == 0) {
                                    return Mono.error(new InvalidAiRequestException("Request body must not be empty."));
                                }
                                return parseAndValidate(rawBytes)
                                        .flatMap(aiRequest -> processApprovedPipeline(exchange, identity, requestId, aiRequest));
                            })
                            .onErrorResume(
                                    DataBufferLimitException.class,
                                    ex -> {
                                        exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "payload_too_large");
                                        return auditService.recordRequestRejected(requestId, identity.employeeId(), identity.tenantId())
                                                .then(writePayloadTooLarge(exchange));
                                    }
                            )
                            .onErrorResume(
                                    InvalidAiRequestException.class,
                                    ex -> {
                                        exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "bad_request");
                                        return auditService.recordRequestRejected(requestId, identity.employeeId(), identity.tenantId())
                                                .then(writeBadRequest(exchange, ex.getMessage()));
                                    }
                            )
                            .onErrorResume(
                                    LlmProviderException.class,
                                    ex -> {
                                        exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "upstream_error");
                                        return auditService.recordUpstreamFailure(requestId, identity.employeeId(), identity.tenantId())
                                                .then(writeLlmError(exchange, ex));
                                    }
                            );
                })
                .onErrorResume(
                        AuditPersistenceException.class,
                        ex -> {
                            exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "audit_unavailable");
                            return writeAuditUnavailable(exchange);
                        }
                );
    }

    private byte[] readAndRelease(DataBuffer dataBuffer) {
        try {
            byte[] bytes = new byte[dataBuffer.readableByteCount()];
            dataBuffer.read(bytes);
            return bytes;
        } finally {
            DataBufferUtils.release(dataBuffer);
        }
    }

    private Mono<AiRequest> parseAndValidate(byte[] rawBytes) {
        AiRequest aiRequest;
        try {
            aiRequest = aiRequestReader.readValue(rawBytes);
        } catch (IOException ex) {
            return Mono.error(new InvalidAiRequestException("Invalid JSON request body."));
        }

        if (aiRequest == null) {
            return Mono.error(new InvalidAiRequestException("Request body must be a JSON object."));
        }

        Set<ConstraintViolation<AiRequest>> violations = validator.validate(aiRequest);
        if (!violations.isEmpty()) {
            String message = violations.iterator().next().getMessage();
            return Mono.error(new InvalidAiRequestException(message));
        }

        return Mono.just(aiRequest);
    }

    private Mono<Void> processApprovedPipeline(
            ServerWebExchange exchange,
            JwtIdentityExtractor.AuthenticatedIdentity identity,
            String requestId,
            AiRequest aiRequest
    ) {
        // Flow order:
        // 1. JWT Authentication (SecurityWebFilterChain)
        // 2. Redis Rate Limiting (RateLimitFilter, order -20)
        // 3. Secret Detection
        // 4. Prompt Injection Detection
        // 5. Sanitized Prompt Processing
        // 6. Redis Cache Lookup
        // 7. External LLM Request on Cache Miss
        // 8. Response Processing & Cache Write
        // 9. Safe Audit Logging & Token Usage Persistence
        // 10. Return AI Response
        return auditService.recordRequestReceived(requestId, identity.employeeId(), identity.tenantId())
                .then(observabilityService.observeMono(
                        "gateway.pii_scan",
                        Map.of(),
                        secretScannerService.scanPromptReactive(aiRequest.prompt())
                ))
                .flatMap(scanResult -> {
                    observabilityService.recordSecretsDetected(scanResult);
                    if (scanResult.hasDetections()) {
                        log.debug(
                                "Sanitized AI prompt: requestId={}, redactedCount={}, categories={}",
                                requestId,
                                scanResult.detectionCount(),
                                scanResult.detectedTypes()
                        );
                    }
                    return auditService.recordSecretDetected(requestId, identity.employeeId(), identity.tenantId(), scanResult)
                            .then(observabilityService.observeMono(
                                    "gateway.prompt_injection",
                                    Map.of(),
                                    promptInjectionService.inspectPromptReactive(scanResult.sanitizedPrompt(), requestId)
                            ))
                            .flatMap(injectionResult -> {
                                if (injectionResult.blocked()) {
                                    observabilityService.recordPromptInjectionBlocked(injectionResult.primaryCategory());
                                    exchange.getAttributes().put(ObservabilityWebFilter.ATTR_ERROR_REASON, "prompt_injection");
                                    exchange.getAttributes().put(ObservabilityWebFilter.ATTR_OUTCOME, "blocked");
                                    return auditService.recordPromptInjectionBlocked(
                                                    requestId,
                                                    identity.employeeId(),
                                                    identity.tenantId(),
                                                    injectionResult
                                            )
                                            .then(writeForbidden(exchange, injectionResult));
                                }
                                return lookupCacheOrCallLlm(exchange, identity, requestId, scanResult);
                            });
                });
    }

    private Mono<Void> lookupCacheOrCallLlm(
            ServerWebExchange exchange,
            JwtIdentityExtractor.AuthenticatedIdentity identity,
            String requestId,
            SecretDetectionResult scanResult
    ) {
        return Mono.fromCallable(() -> {
                    String provider = llmService.activeProviderName();
                    String model = llmService.activeModelName();
                    Map<String, String> modelConfig = Map.of(
                            "temperature", String.valueOf(llmService.configuredTemperature()),
                            "config", defaultModelConfig
                    );
                    return new CacheKeyInput(
                            identity.tenantId(),
                            identity.employeeId(),
                            provider,
                            model,
                            modelConfig,
                            systemPromptVersion,
                            scanResult.sanitizedPrompt()
                    );
                })
                .flatMap(cacheInput -> responseCacheService.getCachedResponse(cacheInput)
                        .map(Optional::of)
                        .defaultIfEmpty(Optional.empty())
                        .flatMap(cachedJson -> {
                            if (cachedJson.isPresent()) {
                                return handleCacheHit(exchange, identity, requestId, cacheInput.provider(), cachedJson.get());
                            }
                            return callLlmAndCache(exchange, identity, requestId, scanResult, cacheInput);
                        }));
    }

    private Mono<Void> handleCacheHit(
            ServerWebExchange exchange,
            JwtIdentityExtractor.AuthenticatedIdentity identity,
            String requestId,
            String provider,
            String cachedJson
    ) {
        String responsePayload = normalizeCachedPayload(cachedJson, requestId);
        observabilityService.recordAiRequestSuccess(provider, true);
        return auditService.recordRequestSanitized(requestId, identity.employeeId(), identity.tenantId())
                .then(writeJsonResponse(exchange, responsePayload, "HIT"));
    }

    private Mono<Void> callLlmAndCache(
            ServerWebExchange exchange,
            JwtIdentityExtractor.AuthenticatedIdentity identity,
            String requestId,
            SecretDetectionResult scanResult,
            CacheKeyInput cacheInput
    ) {
        LlmRequest llmRequest = new LlmRequest(
                scanResult.sanitizedPrompt(),
                cacheInput.model(),
                requestId,
                identity.employeeId(),
                identity.tenantId(),
                llmService.configuredTemperature()
        );

        return llmService.generateResponse(llmRequest)
                .flatMap(llmResponse -> {
                    String serializedResponse = serializeLlmResponse(llmResponse);
                    observabilityService.recordAiRequestSuccess(llmResponse.provider(), false);
                    return auditService.recordRequestSanitized(requestId, identity.employeeId(), identity.tenantId())
                            .then(auditService.recordTokenUsage(llmResponse.tokenUsage()))
                            .then(responseCacheService.cacheResponse(cacheInput, serializedResponse, false, false))
                            .then(writeJsonResponse(exchange, serializedResponse, "MISS"));
                });
    }

    private String normalizeCachedPayload(String cachedJson, String requestId) {
        try {
            LlmResponse parsed = objectMapper.readValue(cachedJson, LlmResponse.class);
            if (parsed != null && parsed.content() != null) {
                return serializeLlmResponse(parsed.asCachedHit(requestId));
            }
        } catch (JsonProcessingException ignored) {
            // Preserve pre-serialized JSON payloads if stored directly by legacy cache callers
        }
        return cachedJson;
    }

    private String serializeLlmResponse(LlmResponse llmResponse) {
        try {
            return objectMapper.writeValueAsString(llmResponse);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize LlmResponse.", ex);
        }
    }

    private Mono<Void> writeJsonResponse(ServerWebExchange exchange, String jsonPayload, String cacheStatus) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.OK);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().set(CACHE_STATUS_HEADER, cacheStatus);
        byte[] bytes = jsonPayload.getBytes(StandardCharsets.UTF_8);
        DataBuffer buffer = response.bufferFactory().wrap(bytes);
        return response.writeWith(Mono.just(buffer));
    }

    private Mono<Void> writeBadRequest(ServerWebExchange exchange, String message) {
        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("status", HttpStatus.BAD_REQUEST.value());
        errorBody.put("error", HttpStatus.BAD_REQUEST.getReasonPhrase());
        errorBody.put("message", message);
        errorBody.put("path", AI_CHAT_PATH);
        return errorResponseWriter.writeJsonError(exchange, HttpStatus.BAD_REQUEST, errorBody);
    }

    private Mono<Void> writeUnsupportedMediaType(ServerWebExchange exchange) {
        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("status", HttpStatus.UNSUPPORTED_MEDIA_TYPE.value());
        errorBody.put("error", HttpStatus.UNSUPPORTED_MEDIA_TYPE.getReasonPhrase());
        errorBody.put("message", "Content-Type must be application/json.");
        errorBody.put("path", AI_CHAT_PATH);
        return errorResponseWriter.writeJsonError(exchange, HttpStatus.UNSUPPORTED_MEDIA_TYPE, errorBody);
    }

    private Mono<Void> writePayloadTooLarge(ServerWebExchange exchange) {
        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("status", HttpStatus.PAYLOAD_TOO_LARGE.value());
        errorBody.put("error", HttpStatus.PAYLOAD_TOO_LARGE.getReasonPhrase());
        errorBody.put("message", "Request body exceeds maximum allowed size.");
        errorBody.put("path", AI_CHAT_PATH);
        return errorResponseWriter.writeJsonError(exchange, HttpStatus.PAYLOAD_TOO_LARGE, errorBody);
    }

    private Mono<Void> writeForbidden(ServerWebExchange exchange, InjectionDetectionResult result) {
        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("status", HttpStatus.FORBIDDEN.value());
        errorBody.put("error", HttpStatus.FORBIDDEN.getReasonPhrase());
        errorBody.put("message", "Request blocked due to suspected prompt injection.");
        errorBody.put("requestId", result.requestId());
        errorBody.put("category", result.primaryCategory().name());
        errorBody.put("categories", result.detectedTypes());
        errorBody.put("path", AI_CHAT_PATH);
        return errorResponseWriter.writeJsonError(exchange, HttpStatus.FORBIDDEN, errorBody);
    }

    private Mono<Void> writeLlmError(ServerWebExchange exchange, LlmProviderException ex) {
        Map<String, Object> errorBody = llmExceptionHandler.buildErrorBody(ex, AI_CHAT_PATH);
        return errorResponseWriter.writeJsonError(exchange, ex.httpStatus(), errorBody);
    }

    private Mono<Void> writeAuditUnavailable(ServerWebExchange exchange) {
        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("status", HttpStatus.SERVICE_UNAVAILABLE.value());
        errorBody.put("error", HttpStatus.SERVICE_UNAVAILABLE.getReasonPhrase());
        errorBody.put("message", "Audit persistence service unavailable. Request rejected fail-closed.");
        errorBody.put("path", AI_CHAT_PATH);
        return errorResponseWriter.writeJsonError(exchange, HttpStatus.SERVICE_UNAVAILABLE, errorBody);
    }

    private static final class InvalidAiRequestException extends RuntimeException {
        InvalidAiRequestException(String message) {
            super(message);
        }
    }
}
