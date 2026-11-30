package com.zenotech.securitygateway.entity;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

/**
 * Reactive R2DBC entity mapped to {@code employee_usage}.
 * Tracks isolated request and block counters per tenant and employee.
 */
@Table("employee_usage")
public record EmployeeUsage(
        @Id Long id,
        @Column("employee_id") String employeeId,
        @Column("tenant_id") String tenantId,
        @Column("total_requests") long totalRequests,
        @Column("blocked_requests") long blockedRequests,
        @Column("timestamp") Instant timestamp
) {
}
