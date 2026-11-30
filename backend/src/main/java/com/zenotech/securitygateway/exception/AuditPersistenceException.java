package com.zenotech.securitygateway.exception;

/**
 * Raised when critical security audit persistence fails so callers can fail closed
 * without silently discarding security events.
 */
public class AuditPersistenceException extends RuntimeException {

    public AuditPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}
