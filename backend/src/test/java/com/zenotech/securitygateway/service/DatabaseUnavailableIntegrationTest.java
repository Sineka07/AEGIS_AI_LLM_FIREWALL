package com.zenotech.securitygateway.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.github.fppt.jedismock.RedisServer;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.zenotech.securitygateway.config.DatabaseHealthIndicator;
import com.zenotech.securitygateway.exception.AuditPersistenceException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.actuate.health.Status;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;
import reactor.test.StepVerifier;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
class DatabaseUnavailableIntegrationTest {

    private static final String TEST_SECRET = generateEphemeralSecret();
    private static final int CLOSED_POSTGRES_PORT = allocateUnusedPort();
    private static final RedisServer REDIS_SERVER = startRedisServer();
    private static final AtomicInteger DOWNSTREAM_CALLS = new AtomicInteger(0);
    private static final DisposableServer DOWNSTREAM_SERVER = startDownstreamServer();

    @Autowired
    private WebTestClient webTestClient;

    @Autowired
    private AuditService auditService;

    @Autowired
    private DatabaseHealthIndicator databaseHealthIndicator;

    @DynamicPropertySource
    static void registerDynamicProperties(DynamicPropertyRegistry registry) {
        registry.add("JWT_SECRET", () -> TEST_SECRET);
        registry.add("REDIS_HOST", REDIS_SERVER::getHost);
        registry.add("REDIS_PORT", REDIS_SERVER::getBindPort);
        registry.add("FLYWAY_ENABLED", () -> "false");
        registry.add("R2DBC_URL", () -> "r2dbc:postgresql://127.0.0.1:" + CLOSED_POSTGRES_PORT + "/ai_security_gateway");
        registry.add("DB_USERNAME", () -> "postgres");
        registry.add("DB_PASSWORD", () -> "test");
        registry.add("gateway.ai.downstream-uri", () -> "http://127.0.0.1:" + DOWNSTREAM_SERVER.port());
    }

    @AfterAll
    static void stopServers() throws IOException {
        DOWNSTREAM_SERVER.disposeNow();
        REDIS_SERVER.stop();
    }

    @Test
    void shouldFailClosedWhenAuditDatabaseIsUnavailable() throws JOSEException {
        String token = createValidJwt("emp-db-down", List.of("DEVELOPER"));

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Explain Spring WebFlux.\"}")
                .exchange()
                .expectStatus().isEqualTo(503)
                .expectBody()
                .jsonPath("$.status").isEqualTo(503);

        assertThat(DOWNSTREAM_CALLS.get()).isZero();
    }

    @Test
    void shouldNotSilentlyDiscardSecurityEventsAndShouldReportDatabaseDown() {
        StepVerifier.create(auditService.recordRequestReceived("req-db-down", "emp-1", "tenant-1"))
                .expectError(AuditPersistenceException.class)
                .verify();

        StepVerifier.create(databaseHealthIndicator.health())
                .assertNext(health -> assertThat(health.getStatus()).isEqualTo(Status.DOWN))
                .verifyComplete();
    }

    private static int allocateUnusedPort() {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private static DisposableServer startDownstreamServer() {
        return HttpServer.create()
                .host("127.0.0.1")
                .port(0)
                .route(routes -> routes.post("/internal/ai/downstream", (request, response) -> {
                    DOWNSTREAM_CALLS.incrementAndGet();
                    return response.status(200).sendString(Mono.just("{\"status\":\"ACCEPTED\"}")).then();
                }))
                .bindNow();
    }

    private static RedisServer startRedisServer() {
        try {
            return RedisServer.newRedisServer().start();
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private static String createValidJwt(String subject, List<String> roles) throws JOSEException {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(subject)
                .claim("tenant_id", "tenant-db-down")
                .claim("roles", roles)
                .issueTime(Date.from(Instant.now()))
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .build();

        SignedJWT signedJwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        signedJwt.sign(new MACSigner(TEST_SECRET.getBytes(StandardCharsets.UTF_8)));
        return signedJwt.serialize();
    }

    private static String generateEphemeralSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }
}
