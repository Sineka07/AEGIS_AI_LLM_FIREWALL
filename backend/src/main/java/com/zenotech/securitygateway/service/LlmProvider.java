package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.dto.LlmRequest;
import com.zenotech.securitygateway.dto.LlmResponse;
import reactor.core.publisher.Mono;

/**
 * Reactive abstraction over external LLM provider integrations.
 */
public interface LlmProvider {

    /**
     * Unique lowercase provider identifier (for example, {@code gemini} or {@code groq}).
     *
     * @return provider key used for configuration-based selection
     */
    String providerName();

    /**
     * Resolves the model name that will be executed for this provider.
     *
     * @param request sanitized LLM request
     * @return active model identifier
     */
    String resolveModel(LlmRequest request);

    /**
     * Executes a non-blocking completion call using only the sanitized prompt.
     *
     * @param request sanitized prompt and request context
     * @return {@link Mono} emitting normalized {@link LlmResponse}
     */
    Mono<LlmResponse> generateResponse(LlmRequest request);
}
