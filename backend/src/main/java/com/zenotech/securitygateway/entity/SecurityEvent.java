package com.zenotech.securitygateway.entity;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

/**
 * Reactive R2DBC entity mapped to {@code security_events}.
 * Records threat categories, severity, and counts without storing any raw secret or prompt values.
 */
@Table("security_events")
public record SecurityEvent(
        @Id Long id,
        @Column("request_id") String requestId,
        @Column("employee_id") String employeeId,
        @Column("tenant_id") String tenantId,
        @Column("threat_type") String threatType,
        @Column("severity") String severity,
        @Column("detection_count") int detectionCount,
        @Column("timestamp") Instant timestamp
) {
}
