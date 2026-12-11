package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.dto.AuditEventStatus;
import com.zenotech.securitygateway.dto.AuditEventType;
import com.zenotech.securitygateway.dto.InjectionDetectionResult;
import com.zenotech.securitygateway.dto.InjectionType;
import com.zenotech.securitygateway.dto.SecretDetectionResult;
import com.zenotech.securitygateway.dto.SecretType;
import com.zenotech.securitygateway.dto.ThreatSeverity;
import com.zenotech.securitygateway.dto.TokenUsage;
import com.zenotech.securitygateway.entity.AuditLog;
import com.zenotech.securitygateway.entity.EmployeeUsage;
import com.zenotech.securitygateway.entity.SecurityEvent;
import com.zenotech.securitygateway.entity.TokenUsageRecord;
import com.zenotech.securitygateway.exception.AuditPersistenceException;
import com.zenotech.securitygateway.repository.AuditLogRepository;
import com.zenotech.securitygateway.repository.EmployeeUsageRepository;
import com.zenotech.securitygateway.repository.SecurityEventRepository;
import com.zenotech.securitygateway.repository.TokenUsageRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * Reactive audit persistence service recording safe security metadata to PostgreSQL via R2DBC.
 * <p>
 * Security guarantees:
 * <ul>
 *     <li>Never stores or logs raw prompts, detected secret values, or raw JWT tokens.</li>
 *     <li>Isolates all audit and usage records by verified {@code tenantId} and {@code employeeId}.</li>
 *     <li>Fails loudly via {@link AuditPersistenceException} with structured fallback logging if the
 *         database is unavailable, so security events are never silently discarded.</li>
 * </ul>
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);
    private static final int MAX_THREAT_TYPE_LENGTH = 255;

    private final AuditLogRepository auditLogRepository;
    private final SecurityEventRepository securityEventRepository;
    private final EmployeeUsageRepository employeeUsageRepository;
    private final TokenUsageRepository tokenUsageRepository;
    private final Clock clock;
    private final ObservabilityService observabilityService;

    public AuditService(
            AuditLogRepository auditLogRepository,
            SecurityEventRepository securityEventRepository,
            EmployeeUsageRepository employeeUsageRepository,
            TokenUsageRepository tokenUsageRepository,
            Clock clock
    ) {
        this(
                auditLogRepository,
                securityEventRepository,
                employeeUsageRepository,
                tokenUsageRepository,
                clock,
                ObservabilityService.noop()
        );
    }

    @Autowired
    public AuditService(
            AuditLogRepository auditLogRepository,
            SecurityEventRepository securityEventRepository,
            EmployeeUsageRepository employeeUsageRepository,
            TokenUsageRepository tokenUsageRepository,
            Clock clock,
            ObservabilityService observabilityService
    ) {
        this.auditLogRepository = auditLogRepository;
        this.securityEventRepository = securityEventRepository;
        this.employeeUsageRepository = employeeUsageRepository;
        this.tokenUsageRepository = tokenUsageRepository;
        this.clock = clock;
        this.observabilityService = observabilityService;
    }

    /**
     * Records an incoming validated AI request and increments total employee usage.
     */
    public Mono<Void> recordRequestReceived(String requestId, String employeeId, String tenantId) {
        Instant now = Instant.now(clock);
        return saveAuditLog(requestId, employeeId, tenantId, AuditEventType.REQUEST_RECEIVED, AuditEventStatus.ALLOWED, now)
                .then(upsertUsage(tenantId, employeeId, 1L, 0L, now))
                .onErrorMap(ex -> wrapAuditFailure(requestId, employeeId, tenantId, AuditEventType.REQUEST_RECEIVED, ex));
    }

    /**
     * Records a secret/PII redaction event with category names and count (never original secret values).
     */
    public Mono<Void> recordSecretDetected(
            String requestId,
            String employeeId,
            String tenantId,
            SecretDetectionResult scanResult
    ) {
        if (scanResult == null || !scanResult.hasDetections()) {
            return Mono.empty();
        }
        Instant now = Instant.now(clock);
        String threatTypes = scanResult.detectedTypes().stream()
                .map(SecretType::name)
                .sorted()
                .collect(Collectors.joining(","));

        return saveAuditLog(requestId, employeeId, tenantId, AuditEventType.SECRET_DETECTED, AuditEventStatus.SANITIZED, now)
                .then(saveSecurityEvent(
                        requestId,
                        employeeId,
                        tenantId,
                        threatTypes,
                        ThreatSeverity.HIGH,
                        scanResult.detectionCount(),
                        now
                ))
                .then()
                .onErrorMap(ex -> wrapAuditFailure(requestId, employeeId, tenantId, AuditEventType.SECRET_DETECTED, ex));
    }

    /**
     * Records a blocked prompt injection attempt and increments the employee's blocked request counter.
     */
    public Mono<Void> recordPromptInjectionBlocked(
            String requestId,
            String employeeId,
            String tenantId,
            InjectionDetectionResult injectionResult
    ) {
        Instant now = Instant.now(clock);
        String threatTypes = injectionResult.detectedTypes().stream()
                .map(InjectionType::name)
                .sorted()
                .collect(Collectors.joining(","));

        return saveAuditLog(requestId, employeeId, tenantId, AuditEventType.PROMPT_INJECTION_BLOCKED, AuditEventStatus.BLOCKED, now)
                .then(saveSecurityEvent(
                        requestId,
                        employeeId,
                        tenantId,
                        threatTypes,
                        ThreatSeverity.CRITICAL,
                        injectionResult.detectedTypes().size(),
                        now
                ))
                .then(upsertUsage(tenantId, employeeId, 0L, 1L, now))
                .onErrorMap(ex -> wrapAuditFailure(requestId, employeeId, tenantId, AuditEventType.PROMPT_INJECTION_BLOCKED, ex));
    }

    /**
     * Records a rate-limit violation and increments both total and blocked employee usage counters.
     */
    public Mono<Void> recordRateLimitExceeded(String requestId, String employeeId, String tenantId) {
        Instant now = Instant.now(clock);
        return saveAuditLog(requestId, employeeId, tenantId, AuditEventType.RATE_LIMIT_EXCEEDED, AuditEventStatus.BLOCKED, now)
                .then(saveSecurityEvent(
                        requestId,
                        employeeId,
                        tenantId,
                        AuditEventType.RATE_LIMIT_EXCEEDED.name(),
                        ThreatSeverity.MEDIUM,
                        1,
                        now
                ))
                .then(upsertUsage(tenantId, employeeId, 1L, 1L, now))
                .onErrorMap(ex -> wrapAuditFailure(requestId, employeeId, tenantId, AuditEventType.RATE_LIMIT_EXCEEDED, ex));
    }

    /**
     * Records that a request passed all security checks and was approved/sanitized for cache/downstream handling.
     */
    public Mono<Void> recordRequestSanitized(String requestId, String employeeId, String tenantId) {
        Instant now = Instant.now(clock);
        return saveAuditLog(requestId, employeeId, tenantId, AuditEventType.REQUEST_SANITIZED, AuditEventStatus.SANITIZED, now)
                .then()
                .onErrorMap(ex -> wrapAuditFailure(requestId, employeeId, tenantId, AuditEventType.REQUEST_SANITIZED, ex));
    }

    /**
     * Records a rejected malformed/invalid request and increments total and blocked usage counters.
     */
    public Mono<Void> recordRequestRejected(String requestId, String employeeId, String tenantId) {
        Instant now = Instant.now(clock);
        return saveAuditLog(requestId, employeeId, tenantId, AuditEventType.REQUEST_REJECTED, AuditEventStatus.REJECTED, now)
                .then(upsertUsage(tenantId, employeeId, 1L, 1L, now))
                .onErrorMap(ex -> wrapAuditFailure(requestId, employeeId, tenantId, AuditEventType.REQUEST_REJECTED, ex));
    }

    /**
     * Records an upstream LLM provider failure after the request had already been counted as received.
     */
    public Mono<Void> recordUpstreamFailure(String requestId, String employeeId, String tenantId) {
        Instant now = Instant.now(clock);
        return saveAuditLog(requestId, employeeId, tenantId, AuditEventType.REQUEST_REJECTED, AuditEventStatus.FAILED, now)
                .then()
                .onErrorMap(ex -> wrapAuditFailure(requestId, employeeId, tenantId, AuditEventType.REQUEST_REJECTED, ex));
    }

    /**
     * Persists actual provider-reported token usage (or {@code UNKNOWN} if omitted by provider).
     */
    public Mono<Void> recordTokenUsage(TokenUsage tokenUsage) {
        if (tokenUsage == null) {
            return Mono.empty();
        }
        Instant now = Instant.now(clock);
        TokenUsageRecord record = new TokenUsageRecord(
                null,
                normalizeRequired(tokenUsage.requestId(), "unknown"),
                normalizeRequired(tokenUsage.employeeId(), "unknown"),
                normalizeRequired(tokenUsage.tenantId(), "default"),
                normalizeRequired(tokenUsage.provider(), "unknown"),
                normalizeRequired(tokenUsage.model(), "unknown"),
                tokenUsage.inputTokens(),
                tokenUsage.outputTokens(),
                tokenUsage.totalTokens(),
                normalizeRequired(tokenUsage.status(), TokenUsage.STATUS_UNKNOWN),
                now
        );
        return tokenUsageRepository.save(record)
                .doOnSuccess(saved -> log.debug(
                        "Recorded token usage: requestId={}, provider={}, model={}, status={}, totalTokens={}",
                        saved.requestId(),
                        saved.provider(),
                        saved.model(),
                        saved.usageStatus(),
                        saved.totalTokens()
                ))
                .then()
                .onErrorMap(ex -> wrapAuditFailure(
                        tokenUsage.requestId(),
                        tokenUsage.employeeId(),
                        tokenUsage.tenantId(),
                        AuditEventType.REQUEST_SANITIZED,
                        ex
                ));
    }

    private Mono<AuditLog> saveAuditLog(
            String requestId,
            String employeeId,
            String tenantId,
            AuditEventType eventType,
            AuditEventStatus eventStatus,
            Instant timestamp
    ) {
        AuditLog entry = new AuditLog(
                null,
                normalizeRequired(requestId, "unknown"),
                normalizeRequired(employeeId, "unknown"),
                normalizeRequired(tenantId, "default"),
                eventType.name(),
                eventStatus.name(),
                timestamp
        );
        return observabilityService.observeMono(
                "audit.persistence",
                Map.of("event_type", eventType.name(), "status", eventStatus.name()),
                auditLogRepository.save(entry)
                        .doOnSuccess(ignored -> observabilityService.updatePostgresConnectivity(true))
        );
    }

    private Mono<SecurityEvent> saveSecurityEvent(
            String requestId,
            String employeeId,
            String tenantId,
            String threatType,
            ThreatSeverity severity,
            int detectionCount,
            Instant timestamp
    ) {
        String safeThreatType = normalizeThreatType(threatType);
        SecurityEvent event = new SecurityEvent(
                null,
                normalizeRequired(requestId, "unknown"),
                normalizeRequired(employeeId, "unknown"),
                normalizeRequired(tenantId, "default"),
                safeThreatType,
                severity.name(),
                Math.max(0, detectionCount),
                timestamp
        );
        return securityEventRepository.save(event);
    }

    private Mono<Void> upsertUsage(
            String tenantId,
            String employeeId,
            long totalIncrement,
            long blockedIncrement,
            Instant timestamp
    ) {
        String safeTenant = normalizeRequired(tenantId, "default");
        String safeEmployee = normalizeRequired(employeeId, "unknown");

        return employeeUsageRepository.incrementUsage(safeTenant, safeEmployee, totalIncrement, blockedIncrement, timestamp)
                .flatMap(updatedRows -> {
                    if (updatedRows != null && updatedRows > 0) {
                        return Mono.empty();
                    }
                    EmployeeUsage initial = new EmployeeUsage(
                            null,
                            safeEmployee,
                            safeTenant,
                            totalIncrement,
                            blockedIncrement,
                            timestamp
                    );
                    return employeeUsageRepository.save(initial)
                            .then()
                            .onErrorResume(DataIntegrityViolationException.class, ex ->
                                    employeeUsageRepository
                                            .incrementUsage(safeTenant, safeEmployee, totalIncrement, blockedIncrement, timestamp)
                                            .then()
                            );
                });
    }

    private Throwable wrapAuditFailure(
            String requestId,
            String employeeId,
            String tenantId,
            AuditEventType eventType,
            Throwable ex
    ) {
        if (ex instanceof AuditPersistenceException) {
            observabilityService.updatePostgresConnectivity(false);
            return ex;
        }
        observabilityService.updatePostgresConnectivity(false);
        // Safe structured fallback audit log: never discard security events silently, never log prompts/secrets.
        log.error(
                "CRITICAL AUDIT PERSISTENCE FAILURE: eventType={}, requestId={}, tenantId={}, employeeId={}, reason={}",
                eventType,
                requestId,
                tenantId,
                employeeId,
                ex.getClass().getSimpleName()
        );
        return new AuditPersistenceException(
                "Failed to persist security audit event " + eventType + " for requestId=" + requestId,
                ex
        );
    }

    private String normalizeRequired(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value.trim();
    }

    private String normalizeThreatType(String threatType) {
        String safe = (threatType == null || threatType.isBlank()) ? "UNKNOWN" : threatType.trim();
        return safe.length() <= MAX_THREAT_TYPE_LENGTH ? safe : safe.substring(0, MAX_THREAT_TYPE_LENGTH);
    }
}
