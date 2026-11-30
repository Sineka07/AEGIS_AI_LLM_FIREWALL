package com.zenotech.securitygateway.dto;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Result of prompt injection inspection containing only safe audit metadata.
 * Original prompt content is intentionally omitted.
 *
 * @param blocked         {@code true} if the prompt matched one or more injection categories
 * @param primaryCategory primary matched {@link InjectionType}, or {@code null} when allowed
 * @param detectedTypes   all matched {@link InjectionType} categories
 * @param requestId       correlation identifier for audit tracing
 */
public record InjectionDetectionResult(
        boolean blocked,
        InjectionType primaryCategory,
        Set<InjectionType> detectedTypes,
        String requestId
) {

    public InjectionDetectionResult {
        detectedTypes = (detectedTypes == null || detectedTypes.isEmpty())
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(detectedTypes));
        requestId = (requestId == null || requestId.isBlank()) ? "unknown" : requestId;
    }

    /**
     * Creates an allowed inspection result.
     *
     * @param requestId request correlation identifier
     * @return non-blocked result
     */
    public static InjectionDetectionResult allowed(String requestId) {
        return new InjectionDetectionResult(false, null, Collections.emptySet(), requestId);
    }

    /**
     * Creates a blocked inspection result using the first matched category as primary.
     *
     * @param requestId     request correlation identifier
     * @param detectedTypes non-empty set of matched injection categories
     * @return blocked result
     */
    public static InjectionDetectionResult blocked(String requestId, Set<InjectionType> detectedTypes) {
        if (detectedTypes == null || detectedTypes.isEmpty()) {
            throw new IllegalArgumentException("Blocked result requires at least one detected InjectionType.");
        }
        EnumSet<InjectionType> copy = EnumSet.copyOf(detectedTypes);
        InjectionType primary = copy.iterator().next();
        return new InjectionDetectionResult(true, primary, copy, requestId);
    }
}
