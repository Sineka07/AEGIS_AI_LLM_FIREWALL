package com.zenotech.securitygateway.dto;

/**
 * Actual token usage reported by an external LLM provider.
 * Counts are never estimated; unavailable metrics are marked as {@code UNKNOWN}.
 *
 * @param inputTokens  actual input/prompt token count, or {@code null} if unreported
 * @param outputTokens actual output/completion token count, or {@code null} if unreported
 * @param totalTokens  actual total token count, or {@code null} if unreported
 * @param status       {@code REPORTED} when provider supplied usage, or {@code UNKNOWN} when unavailable
 * @param provider     LLM provider identifier
 * @param model        model name executed
 * @param requestId    correlation request identifier
 * @param employeeId   verified employee identifier
 * @param tenantId     verified tenant identifier
 */
public record TokenUsage(
        Integer inputTokens,
        Integer outputTokens,
        Integer totalTokens,
        String status,
        String provider,
        String model,
        String requestId,
        String employeeId,
        String tenantId
) {
    public static final String STATUS_REPORTED = "REPORTED";
    public static final String STATUS_UNKNOWN = "UNKNOWN";

    /**
     * Builds a {@link TokenUsage} record from provider-reported counts, or {@code UNKNOWN} if all counts are null.
     */
    public static TokenUsage fromProviderCounts(
            Integer inputTokens,
            Integer outputTokens,
            Integer totalTokens,
            String provider,
            String model,
            String requestId,
            String employeeId,
            String tenantId
    ) {
        boolean hasActualUsage = inputTokens != null || outputTokens != null || totalTokens != null;
        String status = hasActualUsage ? STATUS_REPORTED : STATUS_UNKNOWN;
        return new TokenUsage(
                inputTokens,
                outputTokens,
                totalTokens,
                status,
                provider,
                model,
                requestId,
                employeeId,
                tenantId
        );
    }

    /**
     * Marks token usage explicitly as {@code UNKNOWN} without estimating counts.
     */
    public static TokenUsage unknown(
            String provider,
            String model,
            String requestId,
            String employeeId,
            String tenantId
    ) {
        return new TokenUsage(null, null, null, STATUS_UNKNOWN, provider, model, requestId, employeeId, tenantId);
    }
}
