package com.zenotech.securitygateway.dto;

/**
 * Categories of PII and credentials detected and redacted by the security scanner.
 */
public enum SecretType {
    AWS_KEY("[REDACTED_AWS_KEY]"),
    AWS_SECRET("[REDACTED_AWS_SECRET]"),
    PASSWORD("[REDACTED_PASSWORD]"),
    API_TOKEN("[REDACTED_API_TOKEN]"),
    PAN("[REDACTED_PAN]"),
    EMAIL("[REDACTED_EMAIL]");

    private final String placeholder;

    SecretType(String placeholder) {
        this.placeholder = placeholder;
    }

    /**
     * Returns the non-reversible redaction placeholder for this secret type.
     *
     * @return descriptive redaction placeholder
     */
    public String placeholder() {
        return placeholder;
    }
}
