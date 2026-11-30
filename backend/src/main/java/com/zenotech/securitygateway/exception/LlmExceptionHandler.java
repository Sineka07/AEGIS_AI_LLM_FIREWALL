package com.zenotech.securitygateway.exception;

import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Centralized reactive exception handler mapping {@link LlmProviderException} failures
 * to safe, credential-free HTTP error payloads for both WebFlux controllers and gateway filters.
 */
@RestControllerAdvice
public class LlmExceptionHandler {

    @ExceptionHandler(LlmProviderException.class)
    public Mono<ResponseEntity<Map<String, Object>>> handleLlmProviderException(
            LlmProviderException ex,
            ServerWebExchange exchange
    ) {
        String path = exchange.getRequest().getPath().value();
        Map<String, Object> body = buildErrorBody(ex, path);
        return Mono.just(ResponseEntity.status(ex.httpStatus()).body(body));
    }

    /**
     * Builds a safe JSON error map for gateway filter error handling without exposing secrets or prompts.
     */
    public Map<String, Object> buildErrorBody(LlmProviderException ex, String path) {
        HttpStatus status = ex.httpStatus();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", status.value());
        body.put("error", status.getReasonPhrase());
        body.put("provider", ex.provider());
        body.put("message", ex.getMessage());
        body.put("path", path);
        return body;
    }
}
