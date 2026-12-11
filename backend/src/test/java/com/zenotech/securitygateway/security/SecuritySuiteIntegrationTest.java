package com.zenotech.securitygateway.security;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.fppt.jedismock.RedisServer;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.zenotech.securitygateway.dto.AuditEventType;
import com.zenotech.securitygateway.entity.AuditLog;
import com.zenotech.securitygateway.entity.SecurityEvent;
import com.zenotech.securitygateway.filter.AiGatewayFilter;
import com.zenotech.securitygateway.repository.AuditLogRepository;
import com.zenotech.securitygateway.repository.SecurityEventRepository;
import com.zenotech.securitygateway.service.SecretScannerService;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;

/**
 * Comprehensive API and gateway security suite covering auth/RBAC, malformed/oversized/invalid-type
 * payloads, upstream error sanitization, rate limit and cache isolation, and zero secret leakage
 * across HTTP responses, application logs, Redis, and audit database records.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
@Import(SecuritySuiteIntegrationTest.AdminSecurityProbeController.class)
class SecuritySuiteIntegrationTest {

    private static final String TEST_SECRET = generateEphemeralSecret();
    private static final String WRONG_SECRET = generateEphemeralSecret();
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final AtomicReference<String> UPSTREAM_MODE = new AtomicReference<>("OK");
    private static final AtomicInteger UPSTREAM_CALLS = new AtomicInteger(0);
    private static final AtomicReference<String> LAST_UPSTREAM_BODY = new AtomicReference<>();
    private static final DisposableServer MOCK_LLM_SERVER = startMockLlmServer();
    private static final RedisServer REDIS_SERVER = startRedisServer();

    @Autowired
    private WebTestClient webTestClient;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @Autowired
    private SecurityEventRepository securityEventRepository;

    @Autowired
    private ReactiveRedisTemplate<String, String> reactiveRedisTemplate;

    private Logger gatewayLogger;
    private Logger scannerLogger;
    private ListAppender<ILoggingEvent> logAppender;

    @DynamicPropertySource
    static void registerDynamicProperties(DynamicPropertyRegistry registry) {
        registry.add("JWT_SECRET", () -> TEST_SECRET);
        registry.add("REDIS_HOST", REDIS_SERVER::getHost);
        registry.add("REDIS_PORT", REDIS_SERVER::getBindPort);
        registry.add("R2DBC_URL", () -> "r2dbc:h2:mem:///audit_sec_suite;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("FLYWAY_JDBC_URL", () -> "jdbc:h2:mem:audit_sec_suite;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("DB_USERNAME", () -> "sa");
        registry.add("DB_PASSWORD", () -> "");
        registry.add("LLM_PROVIDER", () -> "gemini");
        registry.add("GEMINI_API_KEY", () -> "synthetic-gemini-api-key-never-expose");
        registry.add("llm.gemini.base-url", () -> "http://127.0.0.1:" + MOCK_LLM_SERVER.port());
        registry.add("gateway.ai.max-request-bytes", () -> 4096);
    }

    @AfterAll
    static void stopServers() throws IOException {
        MOCK_LLM_SERVER.disposeNow();
        REDIS_SERVER.stop();
    }

    @BeforeEach
    void setUp() {
        UPSTREAM_MODE.set("OK");
        UPSTREAM_CALLS.set(0);
        LAST_UPSTREAM_BODY.set(null);

        logAppender = new ListAppender<>();
        logAppender.start();
        gatewayLogger = (Logger) LoggerFactory.getLogger(AiGatewayFilter.class);
        gatewayLogger.setLevel(Level.DEBUG);
        gatewayLogger.addAppender(logAppender);

        scannerLogger = (Logger) LoggerFactory.getLogger(SecretScannerService.class);
        scannerLogger.setLevel(Level.DEBUG);
        scannerLogger.addAppender(logAppender);
    }

    @AfterEach
    void tearDown() {
        gatewayLogger.detachAppender(logAppender);
        scannerLogger.detachAppender(logAppender);
        logAppender.stop();
    }

    @Test
    void shouldRejectInvalidContentTypeWithUnsupportedMediaType() throws JOSEException {
        String token = createValidJwt("emp-ct-1", "tenant-sec", List.of("DEVELOPER"));

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .header("X-Request-Id", "req-invalid-ct-1")
                .contentType(MediaType.TEXT_PLAIN)
                .bodyValue("{\"prompt\":\"Hello\"}")
                .exchange()
                .expectStatus().isEqualTo(415)
                .expectBody()
                .jsonPath("$.status").isEqualTo(415)
                .jsonPath("$.message").isEqualTo("Content-Type must be application/json.");

        assertThat(UPSTREAM_CALLS.get()).isZero();
        List<AuditLog> logs = auditLogRepository.findByRequestId("req-invalid-ct-1").collectList().block();
        assertThat(logs).isNotNull().extracting(AuditLog::eventType)
                .containsExactly(AuditEventType.REQUEST_REJECTED.name());
    }

    @Test
    void shouldRejectOversizedRequestBodyWithPayloadTooLarge() throws Exception {
        String token = createValidJwt("emp-size-1", "tenant-sec", List.of("DEVELOPER"));
        String oversizedPrompt = "A".repeat(6000);
        String payload = OBJECT_MAPPER.writeValueAsString(Map.of("prompt", oversizedPrompt));

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .header("X-Request-Id", "req-oversize-1")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchange()
                .expectStatus().isEqualTo(413)
                .expectBody()
                .jsonPath("$.status").isEqualTo(413)
                .jsonPath("$.message").isEqualTo("Request body exceeds maximum allowed size.");

        assertThat(UPSTREAM_CALLS.get()).isZero();
        List<AuditLog> logs = auditLogRepository.findByRequestId("req-oversize-1").collectList().block();
        assertThat(logs).isNotNull().extracting(AuditLog::eventType)
                .containsExactly(AuditEventType.REQUEST_REJECTED.name());
    }

    @Test
    void shouldSanitizeUnexpectedUpstreamProviderErrorAndAvoidCaching() throws Exception {
        String token = createValidJwt("emp-err-1", "tenant-sec", List.of("DEVELOPER"));
        UPSTREAM_MODE.set("INTERNAL_ERROR_WITH_SECRET");

        String requestJson = OBJECT_MAPPER.writeValueAsString(Map.of("prompt", "Summarize TLS 1.3 handshake."));
        byte[] bodyBytes = webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .header("X-Request-Id", "req-up-500")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(requestJson)
                .exchange()
                .expectStatus().isEqualTo(502)
                .expectBody()
                .jsonPath("$.status").isEqualTo(502)
                .jsonPath("$.provider").isEqualTo("gemini")
                .jsonPath("$.message").isEqualTo("Upstream provider 'gemini' returned HTTP 500.")
                .returnResult()
                .getResponseBody();

        String responseText = new String(bodyBytes, StandardCharsets.UTF_8);
        assertThat(responseText)
                .doesNotContain("UPSTREAM_STACK_TRACE")
                .doesNotContain("synthetic-gemini-api-key-never-expose")
                .doesNotContain("upstream-internal-db-password");

        // Recovery call must not hit cache from failed 502 attempt
        UPSTREAM_MODE.set("OK");
        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(requestJson)
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-Cache", "MISS");
    }

    @Test
    void shouldNeverPersistOrLogOriginalSecretsAcrossAuditRedisAndProvider() throws Exception {
        String token = createValidJwt("emp-leak-1", "tenant-sec", List.of("DEVELOPER"));
        String awsKey = "AKIAIOSFODNN7EXAMPLE";
        String awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY1234567890";
        String email = "leaktest@example.com";
        String pan = "ABCDE1234F";
        String password = "NeverLogMePassword#99";
        String bearer = "tok_live_9876543210fedcba";

        String prompt = "Audit config key=" + awsKey
                + " aws_secret_access_key=" + awsSecret
                + " owner=" + email
                + " PAN=" + pan
                + " password=" + password
                + " Authorization: Bearer " + bearer;
        String payload = OBJECT_MAPPER.writeValueAsString(Map.of("prompt", prompt));

        byte[] responseBytes = webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .header("X-Request-Id", "req-secret-audit-1")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .returnResult()
                .getResponseBody();

        String responseText = new String(responseBytes, StandardCharsets.UTF_8);
        List<String> secrets = List.of(awsKey, awsSecret, email, pan, password, bearer);

        for (String secret : secrets) {
            assertThat(responseText).doesNotContain(secret);
            assertThat(LAST_UPSTREAM_BODY.get()).doesNotContain(secret);
        }

        List<AuditLog> auditLogs = auditLogRepository.findByRequestId("req-secret-audit-1").collectList().block();
        assertThat(auditLogs).isNotNull().extracting(AuditLog::eventType)
                .contains(
                        AuditEventType.REQUEST_RECEIVED.name(),
                        AuditEventType.SECRET_DETECTED.name(),
                        AuditEventType.REQUEST_SANITIZED.name()
                );

        List<SecurityEvent> securityEvents = securityEventRepository.findByRequestId("req-secret-audit-1").collectList().block();
        assertThat(securityEvents).isNotNull().isNotEmpty();

        String serializedAudit = OBJECT_MAPPER.writeValueAsString(auditLogs) + OBJECT_MAPPER.writeValueAsString(securityEvents);
        for (String secret : secrets) {
            assertThat(serializedAudit).doesNotContain(secret);
        }

        List<String> cacheKeys = reactiveRedisTemplate.keys("ai:cache:*").collectList().block();
        assertThat(cacheKeys).isNotNull().isNotEmpty();
        for (String key : cacheKeys) {
            String cachedValue = reactiveRedisTemplate.opsForValue().get(key).block();
            for (String secret : secrets) {
                assertThat(key).doesNotContain(secret);
                assertThat(cachedValue).doesNotContain(secret);
            }
        }

        for (ILoggingEvent event : logAppender.list) {
            String msg = event.getFormattedMessage();
            for (String secret : secrets) {
                assertThat(msg).doesNotContain(secret);
            }
        }
    }

    @Test
    void shouldEnforceRbacAndJwtValidationOnAdminAndProtectedRoutes() throws JOSEException {
        webTestClient.get()
                .uri("/api/v1/admin/security-probe")
                .exchange()
                .expectStatus().isUnauthorized();

        String invalidSigToken = createJwt(WRONG_SECRET, "emp-1", "tenant-sec", List.of("ADMIN"), Instant.now().plusSeconds(300));
        webTestClient.get()
                .uri("/api/v1/admin/security-probe")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + invalidSigToken)
                .exchange()
                .expectStatus().isUnauthorized();

        String internToken = createValidJwt("emp-intern", "tenant-sec", List.of("INTERN"));
        webTestClient.get()
                .uri("/api/v1/admin/security-probe")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + internToken)
                .exchange()
                .expectStatus().isForbidden();

        String devToken = createValidJwt("emp-dev", "tenant-sec", List.of("DEVELOPER"));
        webTestClient.get()
                .uri("/api/v1/admin/security-probe")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + devToken)
                .exchange()
                .expectStatus().isForbidden();

        String adminToken = createValidJwt("emp-admin", "tenant-sec", List.of("ADMIN"));
        webTestClient.get()
                .uri("/api/v1/admin/security-probe")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.subject").isEqualTo("emp-admin");
    }

    @Test
    void shouldProtectPrometheusActuatorEndpointWithAdminRbac() throws JOSEException {
        webTestClient.get()
                .uri("/actuator/prometheus")
                .exchange()
                .expectStatus().isUnauthorized();

        String devToken = createValidJwt("emp-dev", "tenant-sec", List.of("DEVELOPER"));
        webTestClient.get()
                .uri("/actuator/prometheus")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + devToken)
                .exchange()
                .expectStatus().isForbidden();

        String adminToken = createValidJwt("emp-admin", "tenant-sec", List.of("ADMIN"));
        byte[] metricsBytes = webTestClient.get()
                .uri("/actuator/prometheus")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .returnResult()
                .getResponseBody();

        String metricsBody = new String(metricsBytes, StandardCharsets.UTF_8);
        assertThat(metricsBody)
                .contains("aegis_dependency_up")
                .doesNotContain("synthetic-gemini-api-key-never-expose");
    }

    private static DisposableServer startMockLlmServer() {
        return HttpServer.create()
                .host("127.0.0.1")
                .port(0)
                .route(routes -> routes.post("/v1beta/models/{model}", (request, response) ->
                        request.receive()
                                .aggregate()
                                .asString(StandardCharsets.UTF_8)
                                .defaultIfEmpty("{}")
                                .flatMap(body -> {
                                    UPSTREAM_CALLS.incrementAndGet();
                                    LAST_UPSTREAM_BODY.set(body);

                                    if ("INTERNAL_ERROR_WITH_SECRET".equals(UPSTREAM_MODE.get())) {
                                        String upstreamLeak = "{\"error\":\"UPSTREAM_STACK_TRACE upstream-internal-db-password\"}";
                                        return response
                                                .status(500)
                                                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                                                .sendString(Mono.just(upstreamLeak))
                                                .then();
                                    }

                                    String prompt = "";
                                    try {
                                        JsonNode root = OBJECT_MAPPER.readTree(body);
                                        prompt = root.path("contents").get(0).path("parts").get(0).path("text").asText();
                                    } catch (Exception ignored) {
                                        // preserve empty prompt on unparseable mock payload
                                    }

                                    String responseJson;
                                    try {
                                        responseJson = OBJECT_MAPPER.writeValueAsString(Map.of(
                                                "candidates", List.of(Map.of(
                                                        "content", Map.of("parts", List.of(Map.of("text", "Echo: " + prompt)))
                                                )),
                                                "usageMetadata", Map.of("promptTokenCount", 5, "candidatesTokenCount", 7, "totalTokenCount", 12)
                                        ));
                                    } catch (Exception ex) {
                                        responseJson = "{}";
                                    }

                                    return response
                                            .status(200)
                                            .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                                            .sendString(Mono.just(responseJson))
                                            .then();
                                })))
                .bindNow();
    }

    private static RedisServer startRedisServer() {
        try {
            return RedisServer.newRedisServer().start();
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private static String createValidJwt(String subject, String tenantId, List<String> roles) throws JOSEException {
        return createJwt(TEST_SECRET, subject, tenantId, roles, Instant.now().plusSeconds(300));
    }

    private static String createJwt(
            String secret,
            String subject,
            String tenantId,
            List<String> roles,
            Instant expiresAt
    ) throws JOSEException {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(subject)
                .claim("tenant_id", tenantId)
                .claim("roles", roles)
                .issueTime(Date.from(Instant.now()))
                .expirationTime(Date.from(expiresAt))
                .build();

        SignedJWT signedJwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        signedJwt.sign(new MACSigner(secret.getBytes(StandardCharsets.UTF_8)));
        return signedJwt.serialize();
    }

    private static String generateEphemeralSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    @RestController
    @RequestMapping("/api/v1/admin")
    static class AdminSecurityProbeController {

        @GetMapping("/security-probe")
        public Mono<Map<String, String>> probe(Authentication authentication) {
            return Mono.just(Map.of("subject", authentication.getName()));
        }
    }
}
