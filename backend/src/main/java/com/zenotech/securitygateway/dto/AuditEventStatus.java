package com.zenotech.securitygateway.dto;

/**
 * Standardized outcome statuses recorded in {@code audit_logs}.
 */
public enum AuditEventStatus {
    ALLOWED,
    SANITIZED,
    BLOCKED,
    REJECTED,
    FAILED
}
