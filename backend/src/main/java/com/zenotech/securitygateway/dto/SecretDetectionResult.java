package com.zenotech.securitygateway.dto;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Sanitized scan output containing only the redacted prompt, total match count, and detected secret categories.
 * Original secret values are intentionally never stored or exposed.
 *
 * @param sanitizedPrompt prompt text with sensitive values replaced by descriptive placeholders
 * @param detectionCount  total number of sensitive values redacted
 * @param detectedTypes   distinct categories of secrets/PII found in the prompt
 */
public record SecretDetectionResult(
        String sanitizedPrompt,
        int detectionCount,
        Set<SecretType> detectedTypes
) {

    public SecretDetectionResult {
        sanitizedPrompt = sanitizedPrompt == null ? "" : sanitizedPrompt;
        if (detectionCount < 0) {
            throw new IllegalArgumentException("detectionCount cannot be negative.");
        }
        detectedTypes = (detectedTypes == null || detectedTypes.isEmpty())
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(detectedTypes));
    }

    /**
     * Indicates whether one or more sensitive items were detected and redacted.
     *
     * @return {@code true} if at least one secret or PII item was redacted
     */
    public boolean hasDetections() {
        return detectionCount > 0;
    }
}
