package com.zenotech.securitygateway.entity;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

/**
 * Reactive R2DBC entity mapped to {@code token_usage}.
 * Records actual provider-reported token counts (or {@code UNKNOWN} when omitted).
 */
@Table("token_usage")
public record TokenUsageRecord(
        @Id Long id,
        @Column("request_id") String requestId,
        @Column("employee_id") String employeeId,
        @Column("tenant_id") String tenantId,
        @Column("provider") String provider,
        @Column("model") String model,
        @Column("input_tokens") Integer inputTokens,
        @Column("output_tokens") Integer outputTokens,
        @Column("total_tokens") Integer totalTokens,
        @Column("usage_status") String usageStatus,
        @Column("timestamp") Instant timestamp
) {
}
