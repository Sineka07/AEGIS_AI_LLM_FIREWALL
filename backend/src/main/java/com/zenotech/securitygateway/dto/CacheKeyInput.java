package com.zenotech.securitygateway.dto;

import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

/**
 * Scoped cache key input ensuring all cached AI responses remain strictly isolated per tenant,
 * employee, provider, model, model configuration, system prompt version, and sanitized prompt.
 *
 * @param tenantId            verified tenant identifier from JWT claims
 * @param employeeId          verified employee identifier from JWT {@code sub} claim
 * @param provider            external LLM provider identifier
 * @param model               target LLM model identifier
 * @param modelConfiguration  deterministic model parameters (e.g., temperature, max_tokens)
 * @param systemPromptVersion version identifier of the gateway system prompt
 * @param sanitizedPrompt     prompt text AFTER secret redaction (never an unredacted prompt)
 */
public record CacheKeyInput(
        String tenantId,
        String employeeId,
        String provider,
        String model,
        Map<String, String> modelConfiguration,
        String systemPromptVersion,
        String sanitizedPrompt
) {

    public CacheKeyInput {
        requireNonBlank(tenantId, "tenantId");
        requireNonBlank(employeeId, "employeeId");
        requireNonBlank(provider, "provider");
        requireNonBlank(model, "model");
        requireNonBlank(systemPromptVersion, "systemPromptVersion");
        requireNonBlank(sanitizedPrompt, "sanitizedPrompt");

        modelConfiguration = (modelConfiguration == null || modelConfiguration.isEmpty())
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new TreeMap<>(modelConfiguration));
    }

    private static void requireNonBlank(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be null or blank.");
        }
    }
}
