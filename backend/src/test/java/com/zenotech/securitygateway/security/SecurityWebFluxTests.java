package com.zenotech.securitygateway.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
@Import(SecurityWebFluxTests.TestEndpointsController.class)
class SecurityWebFluxTests {

    private static final String TEST_SECRET = generateEphemeralSecret();
    private static final String WRONG_SECRET = generateEphemeralSecret();

    @Autowired
    private WebTestClient webTestClient;

    @DynamicPropertySource
    static void jwtProperties(DynamicPropertyRegistry registry) {
        registry.add("JWT_SECRET", () -> TEST_SECRET);
        registry.add("R2DBC_URL", () -> "r2dbc:h2:mem:///audit_sec_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("FLYWAY_JDBC_URL", () -> "jdbc:h2:mem:audit_sec_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("DB_USERNAME", () -> "sa");
        registry.add("DB_PASSWORD", () -> "");
    }

    @Test
    void healthEndpointShouldBePublic() {
        webTestClient.get()
                .uri("/api/v1/health")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.project").isEqualTo("AI Security Gateway")
                .jsonPath("$.status").isEqualTo("UP")
                .jsonPath("$.message").isEqualTo("Security Gateway is running");
    }

    @Test
    void authenticatedEndpointWithoutTokenShouldReturnUnauthorized() {
        webTestClient.get()
                .uri("/api/v1/test-authenticated")
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void authenticatedEndpointWithMalformedTokenShouldReturnUnauthorized() {
        webTestClient.get()
                .uri("/api/v1/test-authenticated")
                .header(HttpHeaders.AUTHORIZATION, "Bearer not-a-valid-jwt")
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void authenticatedEndpointWithInvalidSignatureShouldReturnUnauthorized() throws JOSEException {
        String token = signJwt(
                WRONG_SECRET,
                "emp-101",
                List.of("DEVELOPER"),
                Instant.now().plusSeconds(300)
        );

        webTestClient.get()
                .uri("/api/v1/test-authenticated")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void authenticatedEndpointWithExpiredTokenShouldReturnUnauthorized() throws JOSEException {
        String token = signJwt(
                TEST_SECRET,
                "emp-101",
                List.of("DEVELOPER"),
                Instant.now().minusSeconds(300)
        );

        webTestClient.get()
                .uri("/api/v1/test-authenticated")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void authenticatedEndpointWithoutExpirationClaimShouldReturnUnauthorized() throws JOSEException {
        String token = signJwt(
                TEST_SECRET,
                "emp-101",
                List.of("DEVELOPER"),
                null
        );

        webTestClient.get()
                .uri("/api/v1/test-authenticated")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void authenticatedEndpointWithoutSubjectClaimShouldReturnUnauthorized() throws JOSEException {
        String token = signJwt(
                TEST_SECRET,
                null,
                List.of("DEVELOPER"),
                Instant.now().plusSeconds(300)
        );

        webTestClient.get()
                .uri("/api/v1/test-authenticated")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void authenticatedEndpointWithInternRoleShouldSucceed() throws JOSEException {
        String token = signJwt(
                TEST_SECRET,
                "emp-intern-01",
                List.of("INTERN"),
                Instant.now().plusSeconds(300)
        );

        webTestClient.get()
                .uri("/api/v1/test-authenticated")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.subject").isEqualTo("emp-intern-01")
                .jsonPath("$.roles[0]").isEqualTo("ROLE_INTERN");
    }

    @Test
    void authenticatedEndpointWithDeveloperRoleShouldSucceed() throws JOSEException {
        String token = signJwt(
                TEST_SECRET,
                "emp-dev-42",
                List.of("DEVELOPER"),
                Instant.now().plusSeconds(300)
        );

        webTestClient.get()
                .uri("/api/v1/test-authenticated")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.subject").isEqualTo("emp-dev-42")
                .jsonPath("$.roles[0]").isEqualTo("ROLE_DEVELOPER");
    }

    @Test
    void adminEndpointWithoutTokenShouldReturnUnauthorized() {
        webTestClient.get()
                .uri("/api/v1/admin/test-admin")
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void adminEndpointWithInternRoleShouldReturnForbidden() throws JOSEException {
        String token = signJwt(
                TEST_SECRET,
                "emp-intern-01",
                List.of("INTERN"),
                Instant.now().plusSeconds(300)
        );

        webTestClient.get()
                .uri("/api/v1/admin/test-admin")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void adminEndpointWithDeveloperRoleShouldReturnForbidden() throws JOSEException {
        String token = signJwt(
                TEST_SECRET,
                "emp-dev-42",
                List.of("DEVELOPER"),
                Instant.now().plusSeconds(300)
        );

        webTestClient.get()
                .uri("/api/v1/admin/test-admin")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void adminEndpointWithAdminRoleShouldSucceed() throws JOSEException {
        String token = signJwt(
                TEST_SECRET,
                "emp-admin-07",
                List.of("ADMIN"),
                Instant.now().plusSeconds(300)
        );

        webTestClient.get()
                .uri("/api/v1/admin/test-admin")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.subject").isEqualTo("emp-admin-07")
                .jsonPath("$.roles[0]").isEqualTo("ROLE_ADMIN");
    }

    private static String signJwt(
            String secret,
            String subject,
            List<String> roles,
            Instant expiresAt
    ) throws JOSEException {
        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .issueTime(Date.from(Instant.now()));

        if (subject != null) {
            claimsBuilder.subject(subject);
        }
        if (roles != null) {
            claimsBuilder.claim("roles", roles);
        }
        if (expiresAt != null) {
            claimsBuilder.expirationTime(Date.from(expiresAt));
        }

        SignedJWT signedJwt = new SignedJWT(
                new JWSHeader(JWSAlgorithm.HS256),
                claimsBuilder.build()
        );
        signedJwt.sign(new MACSigner(secret.getBytes(StandardCharsets.UTF_8)));
        return signedJwt.serialize();
    }

    private static String generateEphemeralSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    @RestController
    @RequestMapping("/api/v1")
    static class TestEndpointsController {

        @GetMapping("/test-authenticated")
        public Mono<Map<String, Object>> authenticated(Authentication authentication) {
            return Mono.just(identityPayload(authentication));
        }

        @GetMapping("/admin/test-admin")
        public Mono<Map<String, Object>> adminOnly(Authentication authentication) {
            return Mono.just(identityPayload(authentication));
        }

        private Map<String, Object> identityPayload(Authentication authentication) {
            List<String> authorities = authentication.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .toList();
            return Map.of(
                    "subject", authentication.getName(),
                    "roles", authorities
            );
        }
    }
}
