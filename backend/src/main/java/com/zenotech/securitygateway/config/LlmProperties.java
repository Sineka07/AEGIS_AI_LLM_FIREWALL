package com.zenotech.securitygateway.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for external LLM provider selection, timeouts, and endpoints.
 * Credentials are supplied exclusively via environment variables.
 */
@ConfigurationProperties(prefix = "llm")
public record LlmProperties(
        String provider,
        String model,
        long connectTimeoutMs,
        long responseTimeoutMs,
        double temperature,
        ProviderEndpoint gemini,
        ProviderEndpoint groq
) {
    public LlmProperties {
        provider = (provider == null || provider.isBlank()) ? "gemini" : provider.trim().toLowerCase();
        model = model == null ? "" : model.trim();
        if (connectTimeoutMs <= 0) {
            connectTimeoutMs = 5000L;
        }
        if (responseTimeoutMs <= 0) {
            responseTimeoutMs = 15000L;
        }
        if (temperature < 0.0 || temperature > 2.0) {
            temperature = 0.2;
        }
        gemini = gemini == null ? new ProviderEndpoint("", "https://generativelanguage.googleapis.com", "gemini-2.0-flash") : gemini;
        groq = groq == null ? new ProviderEndpoint("", "https://api.groq.com", "llama-3.3-70b-versatile") : groq;
    }

    public Duration connectTimeout() {
        return Duration.ofMillis(connectTimeoutMs);
    }

    public Duration responseTimeout() {
        return Duration.ofMillis(responseTimeoutMs);
    }

    /**
     * Resolves the effective model name for the given provider.
     *
     * @param endpoint provider endpoint defaults
     * @return explicit {@code LLM_MODEL} override if set, otherwise provider default model
     */
    public String resolveModel(ProviderEndpoint endpoint) {
        return !model.isBlank() ? model : endpoint.defaultModel();
    }

    public record ProviderEndpoint(
            String apiKey,
            String baseUrl,
            String defaultModel
    ) {
        public ProviderEndpoint {
            apiKey = apiKey == null ? "" : apiKey.trim();
            baseUrl = baseUrl == null ? "" : baseUrl.trim();
            defaultModel = defaultModel == null ? "" : defaultModel.trim();
        }
    }
}
