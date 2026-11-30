package com.zenotech.securitygateway.repository;

import com.zenotech.securitygateway.entity.SecurityEvent;
import org.springframework.data.r2dbc.repository.R2dbcRepository;
import reactor.core.publisher.Flux;

/**
 * Reactive R2DBC repository for {@link SecurityEvent} persistence.
 */
public interface SecurityEventRepository extends R2dbcRepository<SecurityEvent, Long> {

    Flux<SecurityEvent> findByTenantIdAndEmployeeIdOrderByTimestampDesc(String tenantId, String employeeId);

    Flux<SecurityEvent> findByRequestId(String requestId);
}
