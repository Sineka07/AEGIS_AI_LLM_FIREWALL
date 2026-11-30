package com.zenotech.securitygateway.entity;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

/**
 * Reactive R2DBC entity mapped to {@code audit_logs}.
 * Stores only safe metadata; prompts, secrets, and raw JWT tokens are never persisted.
 */
@Table("audit_logs")
public record AuditLog(
        @Id Long id,
        @Column("request_id") String requestId,
        @Column("employee_id") String employeeId,
        @Column("tenant_id") String tenantId,
        @Column("event_type") String eventType,
        @Column("event_status") String eventStatus,
        @Column("timestamp") Instant timestamp
) {
}
