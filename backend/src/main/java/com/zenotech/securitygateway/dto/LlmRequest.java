package com.zenotech.securitygateway.dto;

/**
 * Sanitized prompt request passed to an {@code LlmProvider}.
 * Only redacted/sanitized prompts may be supplied here.
 *
 * @param sanitizedPrompt prompt text after secret redaction and injection verification
 * @param model           optional explicit model override
 * @param requestId       correlation request identifier
 * @param employeeId      verified employee identifier from JWT {@code sub}
 * @param tenantId        verified tenant identifier from JWT claims
 * @param temperature     sampling temperature
 */
public record LlmRequest(
        String sanitizedPrompt,
        String model,
        String requestId,
        String employeeId,
        String tenantId,
        double temperature
) {
    public LlmRequest {
        if (sanitizedPrompt == null || sanitizedPrompt.isBlank()) {
            throw new IllegalArgumentException("sanitizedPrompt must not be blank.");
        }
        model = model == null ? "" : model.trim();
        requestId = (requestId == null || requestId.isBlank()) ? "unknown" : requestId.trim();
        employeeId = (employeeId == null || employeeId.isBlank()) ? "unknown" : employeeId.trim();
        tenantId = (tenantId == null || tenantId.isBlank()) ? "default" : tenantId.trim();
    }
}
