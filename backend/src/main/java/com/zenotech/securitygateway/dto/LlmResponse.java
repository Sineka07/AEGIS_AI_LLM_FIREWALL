package com.zenotech.securitygateway.dto;

/**
 * Normalized AI completion response returned by the gateway.
 *
 * @param provider   external LLM provider identifier ({@code gemini} or {@code groq})
 * @param model      model identifier used to produce the completion
 * @param content    generated response text
 * @param tokenUsage actual provider-reported token usage (or {@code UNKNOWN} if omitted)
 * @param requestId  correlation request identifier
 * @param cached     {@code true} when served from Redis response cache
 */
public record LlmResponse(
        String provider,
        String model,
        String content,
        TokenUsage tokenUsage,
        String requestId,
        boolean cached
) {
    /**
     * Returns a copy of this response flagged as a Redis cache hit.
     */
    public LlmResponse asCachedHit(String currentRequestId) {
        return new LlmResponse(provider, model, content, tokenUsage, currentRequestId, true);
    }
}
