package com.zenotech.securitygateway.filter;

import static org.assertj.core.api.Assertions.assertThat;

import com.github.fppt.jedismock.RedisServer;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.zenotech.securitygateway.config.CacheConfiguration;
import com.zenotech.securitygateway.config.RateLimitProperties;
import com.zenotech.securitygateway.config.RedisHealthIndicator;
import com.zenotech.securitygateway.dto.CacheKeyInput;
import com.zenotech.securitygateway.dto.RateLimitResult;
import com.zenotech.securitygateway.service.AiResponseCacheService;
import com.zenotech.securitygateway.service.CacheKeyGenerator;
import com.zenotech.securitygateway.service.RateLimitService;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.actuate.health.Status;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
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
class RateLimitAndCacheIntegrationTest {

    private static final String TEST_SECRET = generateEphemeralSecret();
    private static final AtomicInteger DOWNSTREAM_CALLS = new AtomicInteger(0);
    private static final DisposableServer DOWNSTREAM_SERVER = startDownstreamServer();
    private static final RedisServer REDIS_SERVER = startRedisServer();

    @Autowired
    private WebTestClient webTestClient;

    @Autowired
    private ReactiveRedisTemplate<String, String> reactiveRedisTemplate;

    @Autowired
    private RedisScript<String> slidingWindowRateLimitScript;

    @Autowired
    private RateLimitProperties rateLimitProperties;

    @Autowired
    private CacheKeyGenerator cacheKeyGenerator;

    @Autowired
    private AiResponseCacheService cacheService;

    @Autowired
    private RedisHealthIndicator redisHealthIndicator;

    @DynamicPropertySource
    static void registerDynamicProperties(DynamicPropertyRegistry registry) {
        registry.add("JWT_SECRET", () -> TEST_SECRET);
        registry.add("REDIS_HOST", REDIS_SERVER::getHost);
        registry.add("REDIS_PORT", REDIS_SERVER::getBindPort);
        registry.add("R2DBC_URL", () -> "r2dbc:h2:mem:///audit_rl_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("FLYWAY_JDBC_URL", () -> "jdbc:h2:mem:audit_rl_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("DB_USERNAME", () -> "sa");
        registry.add("DB_PASSWORD", () -> "");
        registry.add("LLM_PROVIDER", () -> "gemini");
        registry.add("GEMINI_API_KEY", () -> "test-gemini-key");
        registry.add("llm.gemini.base-url", () -> "http://127.0.0.1:" + DOWNSTREAM_SERVER.port());
    }

    @AfterAll
    static void stopServers() throws IOException {
        DOWNSTREAM_SERVER.disposeNow();
        REDIS_SERVER.stop();
    }

    @BeforeEach
    void resetCounter() {
        DOWNSTREAM_CALLS.set(0);
    }

    @Test
    void shouldAllowFirstTenRequestsAndRejectEleventhWithTooManyRequests() throws JOSEException {
        String token = createValidJwt("emp-rl-1", "tenant-acme", List.of("DEVELOPER"));

        for (int i = 1; i <= 10; i++) {
            int expectedRemaining = 10 - i;
            String uniquePrompt = "Explain Java virtual threads case " + i;
            webTestClient.post()
                    .uri("/api/v1/ai/chat")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue("{\"prompt\":\"" + uniquePrompt + "\"}")
                    .exchange()
                    .expectStatus().isOk()
                    .expectHeader().valueEquals("X-RateLimit-Limit", "10")
                    .expectHeader().valueEquals("X-RateLimit-Remaining", String.valueOf(expectedRemaining))
                    .expectHeader().exists("X-RateLimit-Reset")
                    .expectHeader().valueEquals("X-Cache", "MISS");
        }

        assertThat(DOWNSTREAM_CALLS.get()).isEqualTo(10);

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Explain Java virtual threads.\"}")
                .exchange()
                .expectStatus().isEqualTo(429)
                .expectHeader().valueEquals("X-RateLimit-Limit", "10")
                .expectHeader().valueEquals("X-RateLimit-Remaining", "0")
                .expectHeader().exists("Retry-After")
                .expectBody()
                .jsonPath("$.status").isEqualTo(429);

        assertThat(DOWNSTREAM_CALLS.get()).isEqualTo(10);
    }

    @Test
    void shouldIsolateRateLimitsAcrossDifferentEmployees() throws JOSEException {
        String employeeAToken = createValidJwt("emp-iso-a", "tenant-acme", List.of("DEVELOPER"));
        String employeeBToken = createValidJwt("emp-iso-b", "tenant-acme", List.of("DEVELOPER"));

        for (int i = 0; i < 10; i++) {
            webTestClient.post()
                    .uri("/api/v1/ai/chat")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + employeeAToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue("{\"prompt\":\"Hello from employee A\"}")
                    .exchange()
                    .expectStatus().isOk();
        }

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + employeeAToken)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Blocked 11th for A\"}")
                .exchange()
                .expectStatus().isEqualTo(429);

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + employeeBToken)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Hello from employee B\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-RateLimit-Remaining", "9");
    }

    @Test
    void shouldIsolateRateLimitsAcrossDifferentTenantsForSameEmployeeId() throws JOSEException {
        String tenantAlphaToken = createValidJwt("emp-shared-1", "tenant-alpha", List.of("DEVELOPER"));
        String tenantBetaToken = createValidJwt("emp-shared-1", "tenant-beta", List.of("DEVELOPER"));

        for (int i = 0; i < 10; i++) {
            webTestClient.post()
                    .uri("/api/v1/ai/chat")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + tenantAlphaToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue("{\"prompt\":\"Tenant alpha request\"}")
                    .exchange()
                    .expectStatus().isOk();
        }

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + tenantAlphaToken)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Tenant alpha 11th request\"}")
                .exchange()
                .expectStatus().isEqualTo(429);

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + tenantBetaToken)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Tenant beta first request\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-RateLimit-Remaining", "9");
    }

    @Test
    void shouldNotCountRejectedUnauthenticatedRequestsAgainstEmployeeQuota() throws JOSEException {
        String validToken = createValidJwt("emp-unauth-check", "tenant-acme", List.of("DEVELOPER"));

        for (int i = 0; i < 5; i++) {
            webTestClient.post()
                    .uri("/api/v1/ai/chat")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer invalid.token.value")
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue("{\"prompt\":\"Unauthenticated\"}")
                    .exchange()
                    .expectStatus().isUnauthorized();
        }

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + validToken)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"First authenticated request\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-RateLimit-Remaining", "9");
    }

    @Test
    void shouldResetRateLimitAfterRollingWindowExpires() {
        MutableClock mutableClock = new MutableClock(1_700_000_000_000L);
        RateLimitService timedRateLimitService = new RateLimitService(
                reactiveRedisTemplate,
                slidingWindowRateLimitScript,
                rateLimitProperties,
                mutableClock
        );

        for (int i = 0; i < 10; i++) {
            StepVerifier.create(timedRateLimitService.checkRateLimit("tenant-win", "emp-win-1"))
                    .assertNext(result -> assertThat(result.allowed()).isTrue())
                    .verifyComplete();
        }

        StepVerifier.create(timedRateLimitService.checkRateLimit("tenant-win", "emp-win-1"))
                .assertNext(result -> {
                    assertThat(result.allowed()).isFalse();
                    assertThat(result.remaining()).isZero();
                })
                .verifyComplete();

        mutableClock.advanceSeconds(61);

        StepVerifier.create(timedRateLimitService.checkRateLimit("tenant-win", "emp-win-1"))
                .assertNext(result -> {
                    assertThat(result.allowed()).isTrue();
                    assertThat(result.remaining()).isEqualTo(9);
                })
                .verifyComplete();
    }

    @Test
    void shouldSupportCacheHitMissIsolationAndGuardAgainstErrorsOrDisabledConfig() {
        CacheKeyInput employeeOneInput = new CacheKeyInput(
                "tenant-cache-a",
                "emp-cache-1",
                "gemini",
                "llama-3.3-70b",
                Map.of("temperature", "0.2", "max_tokens", "512"),
                "v1",
                "Summarize [REDACTED_EMAIL] onboarding notes."
        );
        CacheKeyInput employeeTwoSameTenant = new CacheKeyInput(
                "tenant-cache-a",
                "emp-cache-2",
                "gemini",
                "llama-3.3-70b",
                Map.of("max_tokens", "512", "temperature", "0.2"),
                "v1",
                "Summarize [REDACTED_EMAIL] onboarding notes."
        );
        CacheKeyInput sameEmployeeOtherTenant = new CacheKeyInput(
                "tenant-cache-b",
                "emp-cache-1",
                "gemini",
                "llama-3.3-70b",
                Map.of("temperature", "0.2", "max_tokens", "512"),
                "v1",
                "Summarize [REDACTED_EMAIL] onboarding notes."
        );
        CacheKeyInput differentProvider = new CacheKeyInput(
                "tenant-cache-a",
                "emp-cache-1",
                "groq",
                "llama-3.3-70b",
                Map.of("temperature", "0.2", "max_tokens", "512"),
                "v1",
                "Summarize [REDACTED_EMAIL] onboarding notes."
        );

        String keyOne = cacheKeyGenerator.generateKey(employeeOneInput);
        String keyTwo = cacheKeyGenerator.generateKey(employeeTwoSameTenant);
        String keyOtherTenant = cacheKeyGenerator.generateKey(sameEmployeeOtherTenant);
        String keyGroq = cacheKeyGenerator.generateKey(differentProvider);

        assertThat(keyOne).startsWith("ai:cache:").hasSize("ai:cache:".length() + 64);
        assertThat(keyOne).isNotEqualTo(keyTwo);
        assertThat(keyOne).isNotEqualTo(keyOtherTenant);
        assertThat(keyOne).isNotEqualTo(keyGroq);

        StepVerifier.create(cacheService.getCachedResponse(employeeOneInput))
                .verifyComplete();

        StepVerifier.create(cacheService.cacheResponse(employeeOneInput, "{\"answer\":\"cached-ok\"}", true, false))
                .expectNext(false)
                .verifyComplete();

        StepVerifier.create(cacheService.cacheResponse(employeeOneInput, "{\"answer\":\"blocked\"}", false, true))
                .expectNext(false)
                .verifyComplete();

        StepVerifier.create(cacheService.cacheResponse(employeeOneInput, "{\"answer\":\"cached-ok\"}"))
                .expectNext(true)
                .verifyComplete();

        StepVerifier.create(cacheService.getCachedResponse(employeeOneInput))
                .expectNext("{\"answer\":\"cached-ok\"}")
                .verifyComplete();

        // Cross-user and cross-tenant lookup must never return another caller's cached payload
        StepVerifier.create(cacheService.getCachedResponse(employeeTwoSameTenant))
                .verifyComplete();
        StepVerifier.create(cacheService.getCachedResponse(sameEmployeeOtherTenant))
                .verifyComplete();

        AiResponseCacheService disabledCacheService = new AiResponseCacheService(
                reactiveRedisTemplate,
                cacheKeyGenerator,
                new CacheConfiguration(false, 300, "ai:cache:")
        );
        StepVerifier.create(disabledCacheService.cacheResponse(employeeOneInput, "{\"answer\":\"new\"}"))
                .expectNext(false)
                .verifyComplete();
        StepVerifier.create(disabledCacheService.getCachedResponse(employeeOneInput))
                .verifyComplete();
    }

    @Test
    void shouldServeCachedResponseFromGatewayUsingSanitizedPromptKey() throws JOSEException {
        String token = createValidJwt("emp-gw-cache", "tenant-gw", List.of("DEVELOPER"));
        CacheKeyInput sanitizedKeyInput = new CacheKeyInput(
                "tenant-gw",
                "emp-gw-cache",
                "gemini",
                "gemini-2.0-flash",
                Map.of("temperature", "0.2", "config", "temperature=0.2"),
                "v1",
                "Review account [REDACTED_EMAIL]"
        );

        String cachedJson = "{\"provider\":\"gemini\",\"model\":\"gemini-2.0-flash\","
                + "\"content\":\"Cached sanitized response\",\"requestId\":\"prev-req\",\"cached\":false}";
        StepVerifier.create(cacheService.cacheResponse(sanitizedKeyInput, cachedJson))
                .expectNext(true)
                .verifyComplete();

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Review account alice@zenotech.com\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-Cache", "HIT")
                .expectBody()
                .jsonPath("$.content").isEqualTo("Cached sanitized response")
                .jsonPath("$.cached").isEqualTo(true);

        assertThat(DOWNSTREAM_CALLS.get()).isZero();
    }

    @Test
    void shouldReportRedisHealthUp() {
        StepVerifier.create(redisHealthIndicator.health())
                .assertNext(health -> assertThat(health.getStatus()).isEqualTo(Status.UP))
                .verifyComplete();
    }

    private static DisposableServer startDownstreamServer() {
        return HttpServer.create()
                .host("127.0.0.1")
                .port(0)
                .route(routes -> routes.post("/v1beta/models/{model}", (request, response) -> {
                    DOWNSTREAM_CALLS.incrementAndGet();
                    return request.receive()
                            .aggregate()
                            .asString(StandardCharsets.UTF_8)
                            .defaultIfEmpty("{}")
                            .flatMap(body -> response
                                    .status(200)
                                    .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                                    .sendString(Mono.just("{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"OK\"}]}}]}"))
                                    .then());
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

    private static String createValidJwt(
            String subject,
            String tenantId,
            List<String> roles
    ) throws JOSEException {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(subject)
                .claim("tenant_id", tenantId)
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

    private static final class MutableClock extends Clock {
        private final AtomicLong currentMillis;

        private MutableClock(long initialMillis) {
            this.currentMillis = new AtomicLong(initialMillis);
        }

        void advanceSeconds(long seconds) {
            currentMillis.addAndGet(seconds * 1000L);
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(currentMillis.get());
        }
    }
}
