package com.zenotech.securitygateway.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for JWT validation bound from environment configuration.
 *
 * @param secret HMAC signing secret supplied via the {@code JWT_SECRET} environment variable
 */
@ConfigurationProperties(prefix = "security.jwt")
public record JwtProperties(String secret) {
}
