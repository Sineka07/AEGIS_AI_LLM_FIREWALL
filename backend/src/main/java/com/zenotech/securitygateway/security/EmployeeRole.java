package com.zenotech.securitygateway.security;

import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

/**
 * Supported employee roles recognized by the AI Security Gateway.
 */
public enum EmployeeRole {
    INTERN,
    DEVELOPER,
    ADMIN;

    private static final String ROLE_PREFIX = "ROLE_";

    /**
     * Parses a role claim value into a supported {@link EmployeeRole}, ignoring an optional {@code ROLE_} prefix.
     *
     * @param rawRole raw role string from the JWT {@code roles} claim
     * @return matching {@link EmployeeRole}, or empty if unrecognized
     */
    public static Optional<EmployeeRole> fromClaimValue(String rawRole) {
        if (rawRole == null || rawRole.isBlank()) {
            return Optional.empty();
        }
        String normalized = rawRole.trim().toUpperCase(Locale.ROOT);
        if (normalized.startsWith(ROLE_PREFIX)) {
            normalized = normalized.substring(ROLE_PREFIX.length());
        }
        String candidate = normalized;
        return Arrays.stream(values())
                .filter(role -> role.name().equals(candidate))
                .findFirst();
    }

    /**
     * Returns the Spring Security authority string for this role.
     *
     * @return authority string prefixed with {@code ROLE_}
     */
    public String authority() {
        return ROLE_PREFIX + name();
    }
}
