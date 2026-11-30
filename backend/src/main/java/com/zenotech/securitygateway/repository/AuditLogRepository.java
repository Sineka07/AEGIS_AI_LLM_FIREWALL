package com.zenotech.securitygateway.repository;

import com.zenotech.securitygateway.entity.AuditLog;
import org.springframework.data.r2dbc.repository.R2dbcRepository;
import reactor.core.publisher.Flux;

/**
 * Reactive R2DBC repository for {@link AuditLog} persistence.
 */
public interface AuditLogRepository extends R2dbcRepository<AuditLog, Long> {

    Flux<AuditLog> findByTenantIdAndEmployeeIdOrderByTimestampDesc(String tenantId, String employeeId);

    Flux<AuditLog> findByRequestId(String requestId);
}
