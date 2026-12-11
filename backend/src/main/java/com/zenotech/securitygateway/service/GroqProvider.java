package com.zenotech.securitygateway.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.zenotech.securitygateway.config.LlmProperties;
import com.zenotech.securitygateway.dto.LlmRequest;
import com.zenotech.securitygateway.dto.LlmResponse;
import com.zenotech.securitygateway.dto.TokenUsage;
import com.zenotech.securitygateway.exception.LlmProviderException;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

/**
 * Reactive Groq Chat Completions API provider using {@link WebClient}.
 * Sends only sanitized prompts and never logs prompts or API keys.
 */
@Component
public class GroqProvider implements LlmProvider {

    public static final String PROVIDER_NAME = "groq";

    private final LlmProperties properties;
    private final LlmWebClientSupport clientSupport;
    private final WebClient webClient;

    public GroqProvider(
            LlmProperties properties,
            LlmWebClientSupport clientSupport,
            WebClient.Builder webClientBuilder
    ) {
        this.properties = properties;
        this.clientSupport = clientSupport;
        this.webClient = clientSupport.buildClient(webClientBuilder, properties, properties.groq().baseUrl());
    }

    @Override
    public String providerName() {
        return PROVIDER_NAME;
    }

    @Override
    public String resolveModel(LlmRequest request) {
        if (request != null && !request.model().isBlank()) {
            return request.model();
        }
        return properties.resolveModel(properties.groq());
    }

    @Override
    public Mono<LlmResponse> generateResponse(LlmRequest request) {
        return Mono.defer(() -> {
            String apiKey = clientSupport.requireApiKey(PROVIDER_NAME, properties.groq().apiKey());
            String model = resolveModel(request);
            double temperature = request.temperature() > 0 ? request.temperature() : properties.temperature();

            Map<String, Object> body = Map.of(
                    "model", model,
                    "messages", List.of(Map.of("role", "user", "content", request.sanitizedPrompt())),
                    "temperature", temperature
            );

            return webClient.post()
                    .uri("/openai/v1/chat/completions")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + apiKey)
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(body)
                    .retrieve()
                    .onStatus(
                            HttpStatusCode::isError,
                            response -> clientSupport.mapHttpError(PROVIDER_NAME, response)
                    )
                    .bodyToMono(JsonNode.class)
                    .timeout(properties.responseTimeout())
                    .map(json -> parseResponse(json, model, request))
                    .onErrorMap(ex -> clientSupport.mapTransportError(PROVIDER_NAME, ex));
        });
    }

    private LlmResponse parseResponse(JsonNode root, String model, LlmRequest request) {
        JsonNode choices = root.path("choices");
        if (!choices.isArray() || choices.isEmpty()) {
            throw new LlmProviderException(
                    PROVIDER_NAME,
                    HttpStatus.BAD_GATEWAY,
                    "Groq response contained no choices."
            );
        }

        JsonNode message = choices.get(0).path("message");
        if (!message.hasNonNull("content")) {
            throw new LlmProviderException(
                    PROVIDER_NAME,
                    HttpStatus.BAD_GATEWAY,
                    "Groq response contained no generated message content."
            );
        }

        String content = message.get("content").asText();
        TokenUsage tokenUsage = extractTokenUsage(root.path("usage"), model, request);
        return new LlmResponse(PROVIDER_NAME, model, content, tokenUsage, request.requestId(), false);
    }

    private TokenUsage extractTokenUsage(JsonNode usageNode, String model, LlmRequest request) {
        if (usageNode == null || usageNode.isMissingNode() || usageNode.isNull()) {
            return TokenUsage.unknown(
                    PROVIDER_NAME,
                    model,
                    request.requestId(),
                    request.employeeId(),
                    request.tenantId()
            );
        }
        Integer inputTokens = clientSupport.readOptionalInt(usageNode, "prompt_tokens");
        Integer outputTokens = clientSupport.readOptionalInt(usageNode, "completion_tokens");
        Integer totalTokens = clientSupport.readOptionalInt(usageNode, "total_tokens");
        return TokenUsage.fromProviderCounts(
                inputTokens,
                outputTokens,
                totalTokens,
                PROVIDER_NAME,
                model,
                request.requestId(),
                request.employeeId(),
                request.tenantId()
        );
    }
}
