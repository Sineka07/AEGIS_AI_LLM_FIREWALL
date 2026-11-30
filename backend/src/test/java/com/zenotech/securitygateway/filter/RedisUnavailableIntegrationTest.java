package com.zenotech.securitygateway.filter;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.zenotech.securitygateway.config.RedisHealthIndicator;
import com.zenotech.securitygateway.dto.CacheKeyInput;
import com.zenotech.securitygateway.service.AiResponseCacheService;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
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
class RedisUnavailableIntegrationTest {

    private static final String TEST_SECRET = generateEphemeralSecret();
    private static final int CLOSED_REDIS_PORT = allocateUnusedPort();
    private static final AtomicInteger DOWNSTREAM_CALLS = new AtomicInteger(0);
    private static final DisposableServer DOWNSTREAM_SERVER = startDownstreamServer();

    @Autowired
    private WebTestClient webTestClient;

    @Autowired
    private RedisHealthIndicator redisHealthIndicator;

    @Autowired
    private AiResponseCacheService cacheService;

    @DynamicPropertySource
    static void registerDynamicProperties(DynamicPropertyRegistry registry) {
        registry.add("JWT_SECRET", () -> TEST_SECRET);
        registry.add("REDIS_HOST", () -> "127.0.0.1");
        registry.add("REDIS_PORT", () -> CLOSED_REDIS_PORT);
        registry.add("R2DBC_URL", () -> "r2dbc:h2:mem:///audit_redis_down_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("FLYWAY_JDBC_URL", () -> "jdbc:h2:mem:audit_redis_down_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("DB_USERNAME", () -> "sa");
        registry.add("DB_PASSWORD", () -> "");
        registry.add("gateway.ai.downstream-uri", () -> "http://127.0.0.1:" + DOWNSTREAM_SERVER.port());
    }

    @AfterAll
    static void stopDownstreamServer() {
        DOWNSTREAM_SERVER.disposeNow();
    }

    @Test
    void shouldFailClosedForProtectedAiRequestsWhenRedisIsUnavailable() throws JOSEException {
        String token = createValidJwt("emp-down-1", List.of("DEVELOPER"));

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
    void shouldKeepPublicHealthEndpointAvailableAndReportRedisDown() {
        webTestClient.get()
                .uri("/api/v1/health")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.status").isEqualTo("UP");

        StepVerifier.create(redisHealthIndicator.health())
                .assertNext(health -> assertThat(health.getStatus()).isEqualTo(Status.DOWN))
                .verifyComplete();
    }

    @Test
    void shouldDegradeCacheServiceSafelyWhenRedisIsUnavailable() {
        CacheKeyInput input = new CacheKeyInput(
                "tenant-1",
                "emp-1",
                "gemini",
                "default",
                Map.of("temperature", "0.2"),
                "v1",
                "Safe prompt"
        );

        StepVerifier.create(cacheService.getCachedResponse(input))
                .verifyComplete();

        StepVerifier.create(cacheService.cacheResponse(input, "{\"ok\":true}"))
                .expectNext(false)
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

    private static String createValidJwt(String subject, List<String> roles) throws JOSEException {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(subject)
                .claim("tenant_id", "tenant-down")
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
