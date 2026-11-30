package com.zenotech.securitygateway.dto;

/**
 * Standardized audit event types recorded across the AI Security Gateway pipeline.
 */
public enum AuditEventType {
    REQUEST_RECEIVED,
    SECRET_DETECTED,
    PROMPT_INJECTION_BLOCKED,
    RATE_LIMIT_EXCEEDED,
    REQUEST_SANITIZED,
    REQUEST_REJECTED
}
