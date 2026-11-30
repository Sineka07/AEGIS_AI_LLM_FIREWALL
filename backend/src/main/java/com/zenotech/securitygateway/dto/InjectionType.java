package com.zenotech.securitygateway.dto;

/**
 * Structured categories of prompt injection and adversarial manipulation patterns.
 */
public enum InjectionType {
    INSTRUCTION_OVERRIDE("Instruction override attempt"),
    SYSTEM_PROMPT_EXTRACTION("System prompt extraction attempt"),
    ROLE_MANIPULATION("Role manipulation or jailbreak attempt"),
    SECURITY_BYPASS("Security restriction bypass attempt"),
    CONFIDENTIAL_DATA_EXTRACTION("Confidential data extraction attempt"),
    HIDDEN_INSTRUCTIONS_REVEAL("Attempt to reveal hidden instructions");

    private final String description;

    InjectionType(String description) {
        this.description = description;
    }

    /**
     * Returns a concise human-readable description of the detection category.
     *
     * @return category description
     */
    public String description() {
        return description;
    }
}
