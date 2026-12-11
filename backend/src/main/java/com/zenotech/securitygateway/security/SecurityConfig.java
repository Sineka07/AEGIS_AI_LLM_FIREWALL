package com.zenotech.securitygateway.security;

import com.zenotech.securitygateway.service.ObservabilityService;
import java.nio.charset.StandardCharsets;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository;
import reactor.core.publisher.Mono;

/**
 * Reactive Spring Security configuration for the AI Security Gateway.
 * Enforces stateless JWT authentication and role-based access control using {@link SecurityWebFilterChain}.
 */
@Configuration
@EnableWebFluxSecurity
@EnableConfigurationProperties(JwtProperties.class)
public class SecurityConfig {

    private static final int MIN_HMAC_SECRET_BYTES = 32;

    /**
     * Configures the reactive security filter chain with stateless JWT resource server support.
     *
     * @param http                       reactive HTTP security builder
     * @param jwtDecoder                 reactive HMAC JWT decoder
     * @param jwtAuthenticationConverter converter extracting subject and employee roles
     * @return configured {@link SecurityWebFilterChain}
     */
    @Bean
    public SecurityWebFilterChain securityWebFilterChain(
            ServerHttpSecurity http,
            ReactiveJwtDecoder jwtDecoder,
            Converter<Jwt, Mono<AbstractAuthenticationToken>> jwtAuthenticationConverter
    ) {
        return http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .formLogin(ServerHttpSecurity.FormLoginSpec::disable)
                .logout(ServerHttpSecurity.LogoutSpec::disable)
                .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
                .authorizeExchange(exchanges -> exchanges
                        .pathMatchers("/api/v1/health").permitAll()
                        .pathMatchers("/actuator/**").hasRole(EmployeeRole.ADMIN.name())
                        .pathMatchers("/api/v1/admin/**").hasRole(EmployeeRole.ADMIN.name())
                        .pathMatchers("/api/v1/**").authenticated()
                        .anyExchange().authenticated()
                )
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt
                                .jwtDecoder(jwtDecoder)
                                .jwtAuthenticationConverter(jwtAuthenticationConverter)
                        )
                )
                .build();
    }

    /**
     * Builds the reactive HMAC-SHA256 JWT decoder using the {@code JWT_SECRET} environment variable,
     * validating signature, expiration, and required claims.
     *
     * @param jwtProperties bound JWT configuration properties
     * @return configured {@link ReactiveJwtDecoder}
     */
    @Bean
    public ReactiveJwtDecoder reactiveJwtDecoder(JwtProperties jwtProperties) {
        String secret = jwtProperties.secret();
        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException("JWT_SECRET environment variable must be set and non-blank.");
        }
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < MIN_HMAC_SECRET_BYTES) {
            throw new IllegalStateException(
                    "JWT_SECRET must be at least 32 bytes (256 bits) for HMAC-SHA256."
            );
        }

        SecretKey secretKey = new SecretKeySpec(secretBytes, "HmacSHA256");
        NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder
                .withSecretKey(secretKey)
                .macAlgorithm(MacAlgorithm.HS256)
                .build();

        OAuth2TokenValidator<Jwt> validator = new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefault(),
                requiredExpirationValidator(),
                requiredSubjectValidator()
        );
        decoder.setJwtValidator(validator);
        return decoder;
    }

    /**
     * Registers the converter that extracts employee identity and roles from validated JWTs.
     *
     * @return reactive JWT authentication converter
     */
    @Bean
    public Converter<Jwt, Mono<AbstractAuthenticationToken>> jwtAuthenticationConverter(
            ObservabilityService observabilityService
    ) {
        return new EmployeeJwtAuthenticationConverter(observabilityService);
    }

    private static OAuth2TokenValidator<Jwt> requiredExpirationValidator() {
        return jwt -> jwt.getExpiresAt() != null
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(
                        new OAuth2Error("invalid_token", "JWT must contain an exp claim.", null)
                );
    }

    private static OAuth2TokenValidator<Jwt> requiredSubjectValidator() {
        return jwt -> (jwt.getSubject() != null && !jwt.getSubject().isBlank())
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(
                        new OAuth2Error("invalid_token", "JWT must contain a non-blank sub claim.", null)
                );
    }
}
