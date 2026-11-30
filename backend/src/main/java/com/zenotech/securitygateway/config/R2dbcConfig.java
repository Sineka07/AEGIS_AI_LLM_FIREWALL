package com.zenotech.securitygateway.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.data.r2dbc.repository.config.EnableR2dbcRepositories;

/**
 * Enables Spring Data R2DBC reactive repositories for audit and security event persistence.
 * JDBC is reserved solely for Flyway schema migrations at startup.
 */
@Configuration
@EnableR2dbcRepositories(basePackages = "com.zenotech.securitygateway.repository")
public class R2dbcConfig {
}
