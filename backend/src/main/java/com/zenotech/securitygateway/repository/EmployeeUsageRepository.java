package com.zenotech.securitygateway.repository;

import com.zenotech.securitygateway.entity.EmployeeUsage;
import java.time.Instant;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.r2dbc.repository.R2dbcRepository;
import reactor.core.publisher.Mono;

/**
 * Reactive R2DBC repository for tenant- and employee-isolated {@link EmployeeUsage} counters.
 */
public interface EmployeeUsageRepository extends R2dbcRepository<EmployeeUsage, Long> {

    Mono<EmployeeUsage> findByTenantIdAndEmployeeId(String tenantId, String employeeId);

    @Modifying
    @Query("""
            UPDATE employee_usage
            SET total_requests = total_requests + :totalIncrement,
                blocked_requests = blocked_requests + :blockedIncrement,
                timestamp = :timestamp
            WHERE tenant_id = :tenantId AND employee_id = :employeeId
            """)
    Mono<Integer> incrementUsage(
            String tenantId,
            String employeeId,
            long totalIncrement,
            long blockedIncrement,
            Instant timestamp
    );
}
