package com.zenotech.securitygateway.repository;

import com.zenotech.securitygateway.entity.TokenUsageRecord;
import org.springframework.data.r2dbc.repository.R2dbcRepository;
import reactor.core.publisher.Flux;

/**
 * Reactive R2DBC repository for {@link TokenUsageRecord} persistence.
 */
public interface TokenUsageRepository extends R2dbcRepository<TokenUsageRecord, Long> {

    Flux<TokenUsageRecord> findByRequestId(String requestId);

    Flux<TokenUsageRecord> findByTenantIdAndEmployeeIdOrderByTimestampDesc(String tenantId, String employeeId);
}
