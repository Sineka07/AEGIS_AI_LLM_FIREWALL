package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.dto.InjectionDetectionResult;
import com.zenotech.securitygateway.dto.InjectionType;
import com.zenotech.securitygateway.security.PromptInjectionDetector;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * Reactive service orchestrating prompt injection detection and safe audit metadata logging.
 * Never logs or persists original prompt content.
 */
@Service
public class PromptInjectionService {

    private static final Logger log = LoggerFactory.getLogger(PromptInjectionService.class);

    private final PromptInjectionDetector detector;

    public PromptInjectionService(PromptInjectionDetector detector) {
        this.detector = detector;
    }

    /**
     * Inspects a prompt reactively for suspected injection patterns.
     *
     * @param prompt    sanitized prompt text
     * @param requestId correlation identifier for safe audit metadata
     * @return {@link Mono} emitting {@link InjectionDetectionResult}
     */
    public Mono<InjectionDetectionResult> inspectPromptReactive(String prompt, String requestId) {
        return Mono.fromSupplier(() -> inspectPrompt(prompt, requestId));
    }

    /**
     * Evaluates a prompt synchronously and records only safe audit metadata when blocked.
     *
     * @param prompt    sanitized prompt text
     * @param requestId correlation identifier for safe audit metadata
     * @return {@link InjectionDetectionResult}
     */
    public InjectionDetectionResult inspectPrompt(String prompt, String requestId) {
        Set<InjectionType> detectedTypes = detector.detect(prompt);
        if (detectedTypes.isEmpty()) {
            return InjectionDetectionResult.allowed(requestId);
        }

        InjectionDetectionResult result = InjectionDetectionResult.blocked(requestId, detectedTypes);
        // Safe audit metadata only: requestId and structured categories, never prompt content.
        log.warn(
                "Blocked suspected prompt injection: requestId={}, primaryCategory={}, categories={}",
                result.requestId(),
                result.primaryCategory(),
                result.detectedTypes()
        );
        return result;
    }
}
