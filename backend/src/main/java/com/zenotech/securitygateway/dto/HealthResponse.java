package com.zenotech.securitygateway.dto;

/**
 * Response payload for the gateway health check endpoint.
 *
 * @param project human-readable service name
 * @param status  operational status of the gateway
 * @param message descriptive status message
 */
public record HealthResponse(
        String project,
        String status,
        String message
) {
}
