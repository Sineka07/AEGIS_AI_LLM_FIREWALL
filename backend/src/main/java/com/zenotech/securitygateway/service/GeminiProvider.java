package com.zenotech.securitygateway.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.zenotech.securitygateway.config.LlmProperties;
import com.zenotech.securitygateway.dto.LlmRequest;
import com.zenotech.securitygateway.dto.LlmResponse;
import com.zenotech.securitygateway.dto.TokenUsage;
import com.zenotech.securitygateway.exception.LlmProviderException;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

/**
 * Reactive Google Gemini API provider using {@link WebClient}.
 * Sends only sanitized prompts and never logs prompts or API keys.
 */
@Component
public class GeminiProvider implements LlmProvider {

    public static final String PROVIDER_NAME = "gemini";
    private static final String API_KEY_HEADER = "x-goog-api-key";

    private final LlmProperties properties;
    private final LlmWebClientSupport clientSupport;
    private final WebClient webClient;

    public GeminiProvider(
            LlmProperties properties,
            LlmWebClientSupport clientSupport,
            WebClient.Builder webClientBuilder
    ) {
        this.properties = properties;
        this.clientSupport = clientSupport;
        this.webClient = clientSupport.buildClient(webClientBuilder, properties, properties.gemini().baseUrl());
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
        return properties.resolveModel(properties.gemini());
    }

    @Override
    public Mono<LlmResponse> generateResponse(LlmRequest request) {
        return Mono.defer(() -> {
            String apiKey = clientSupport.requireApiKey(PROVIDER_NAME, properties.gemini().apiKey());
            String model = resolveModel(request);
            double temperature = request.temperature() > 0 ? request.temperature() : properties.temperature();

            Map<String, Object> body = Map.of(
                    "contents", List.of(
                            Map.of("parts", List.of(Map.of("text", request.sanitizedPrompt())))
                    ),
                    "generationConfig", Map.of("temperature", temperature)
            );

            return webClient.post()
                    .uri("/v1beta/models/{model}:generateContent", model)
                    .header(API_KEY_HEADER, apiKey)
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
        JsonNode candidates = root.path("candidates");
        if (!candidates.isArray() || candidates.isEmpty()) {
            throw new LlmProviderException(
                    PROVIDER_NAME,
                    HttpStatus.BAD_GATEWAY,
                    "Gemini response contained no candidates."
            );
        }

        JsonNode parts = candidates.get(0).path("content").path("parts");
        if (!parts.isArray() || parts.isEmpty() || !parts.get(0).hasNonNull("text")) {
            throw new LlmProviderException(
                    PROVIDER_NAME,
                    HttpStatus.BAD_GATEWAY,
                    "Gemini response contained no generated text."
            );
        }

        String content = parts.get(0).get("text").asText();
        TokenUsage tokenUsage = extractTokenUsage(root.path("usageMetadata"), model, request);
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
        Integer inputTokens = clientSupport.readOptionalInt(usageNode, "promptTokenCount");
        Integer outputTokens = clientSupport.readOptionalInt(usageNode, "candidatesTokenCount");
        Integer totalTokens = clientSupport.readOptionalInt(usageNode, "totalTokenCount");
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
