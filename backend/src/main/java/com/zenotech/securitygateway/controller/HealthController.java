package com.zenotech.securitygateway.controller;

import com.zenotech.securitygateway.dto.HealthResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * REST controller exposing the gateway health check endpoint.
 */
@RestController
@RequestMapping("/api/v1")
public class HealthController {

    private static final HealthResponse HEALTH_RESPONSE = new HealthResponse(
            "AI Security Gateway",
            "UP",
            "Security Gateway is running"
    );

    /**
     * Returns the current health status of the AI Security Gateway.
     *
     * @return HTTP 200 OK containing the gateway health payload
     */
    @GetMapping("/health")
    public Mono<ResponseEntity<HealthResponse>> health() {
        return Mono.just(ResponseEntity.ok(HEALTH_RESPONSE));
    }
}
