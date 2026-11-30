package com.zenotech.securitygateway.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Incoming AI prompt request payload accepted by the gateway chat endpoint.
 *
 * @param prompt user prompt text to be scanned and sanitized before forwarding
 */
public record AiRequest(
        @NotBlank(message = "Prompt is required and must not be blank.")
        String prompt
) {
}
