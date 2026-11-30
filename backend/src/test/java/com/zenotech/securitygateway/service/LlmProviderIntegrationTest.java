package com.zenotech.securitygateway.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.fppt.jedismock.RedisServer;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.zenotech.securitygateway.config.LlmProperties;
import com.zenotech.securitygateway.config.LlmProperties.ProviderEndpoint;
import com.zenotech.securitygateway.dto.LlmRequest;
import com.zenotech.securitygateway.dto.TokenUsage;
import com.zenotech.securitygateway.entity.TokenUsageRecord;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmAuthenticationException;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmConfigurationException;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmRateLimitException;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmTimeoutException;
import com.zenotech.securitygateway.repository.TokenUsageRepository;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;
import reactor.test.StepVerifier;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
class LlmProviderIntegrationTest {

    private static final String TEST_SECRET = generateEphemeralSecret();
    private static final String GEMINI_TEST_KEY = "test-gemini-secret-placeholder";
    private static final String GROQ_TEST_KEY = "test-groq-secret-placeholder";
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private static final AtomicReference<String> MOCK_MODE = new AtomicReference<>("OK");
    private static final AtomicInteger GEMINI_CALLS = new AtomicInteger(0);
    private static final AtomicInteger GROQ_CALLS = new AtomicInteger(0);
    private static final AtomicReference<String> LAST_GEMINI_BODY = new AtomicReference<>();
    private static final AtomicReference<String> LAST_GROQ_BODY = new AtomicReference<>();
    private static final AtomicReference<String> LAST_GEMINI_API_KEY_HEADER = new AtomicReference<>();
    private static final AtomicReference<String> LAST_GROQ_AUTH_HEADER = new AtomicReference<>();

    private static final DisposableServer MOCK_LLM_SERVER = startMockLlmServer();
    private static final RedisServer REDIS_SERVER = startRedisServer();

    @Autowired
    private WebTestClient webTestClient;

    @Autowired
    private TokenUsageRepository tokenUsageRepository;

    @DynamicPropertySource
    static void registerDynamicProperties(DynamicPropertyRegistry registry) {
        registry.add("JWT_SECRET", () -> TEST_SECRET);
        registry.add("REDIS_HOST", REDIS_SERVER::getHost);
        registry.add("REDIS_PORT", REDIS_SERVER::getBindPort);
        registry.add("R2DBC_URL", () -> "r2dbc:h2:mem:///audit_llm_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("FLYWAY_JDBC_URL", () -> "jdbc:h2:mem:audit_llm_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("DB_USERNAME", () -> "sa");
        registry.add("DB_PASSWORD", () -> "");
        registry.add("LLM_PROVIDER", () -> "gemini");
        registry.add("LLM_MODEL", () -> "gemini-2.0-flash");
        registry.add("GEMINI_API_KEY", () -> GEMINI_TEST_KEY);
        registry.add("GROQ_API_KEY", () -> GROQ_TEST_KEY);
        registry.add("llm.connect-timeout-ms", () -> 1000);
        registry.add("llm.response-timeout-ms", () -> 400);
        registry.add("llm.gemini.base-url", () -> "http://127.0.0.1:" + MOCK_LLM_SERVER.port());
        registry.add("llm.groq.base-url", () -> "http://127.0.0.1:" + MOCK_LLM_SERVER.port());
    }

    @AfterAll
    static void stopServers() throws IOException {
        MOCK_LLM_SERVER.disposeNow();
        REDIS_SERVER.stop();
    }

    @BeforeEach
    void resetState() {
        MOCK_MODE.set("OK");
        GEMINI_CALLS.set(0);
        GROQ_CALLS.set(0);
        LAST_GEMINI_BODY.set(null);
        LAST_GROQ_BODY.set(null);
        LAST_GEMINI_API_KEY_HEADER.set(null);
        LAST_GROQ_AUTH_HEADER.set(null);
    }

    @Test
    void shouldHandleGeminiProviderResponseAndExtractActualTokenUsage() {
        GeminiProvider geminiProvider = new GeminiProvider(
                buildProperties("gemini", GEMINI_TEST_KEY, GROQ_TEST_KEY, 1000),
                new LlmWebClientSupport(),
                WebClient.builder()
        );
        LlmRequest request = new LlmRequest("Explain reactive streams", "", "req-gem-1", "emp-1", "tenant-1", 0.2);

        StepVerifier.create(geminiProvider.generateResponse(request))
                .assertNext(response -> {
                    assertThat(response.provider()).isEqualTo("gemini");
                    assertThat(response.model()).isEqualTo("gemini-2.0-flash");
                    assertThat(response.content()).isEqualTo("Gemini response for: Explain reactive streams");
                    assertThat(response.cached()).isFalse();
                    assertThat(response.tokenUsage().status()).isEqualTo(TokenUsage.STATUS_REPORTED);
                    assertThat(response.tokenUsage().inputTokens()).isEqualTo(15);
                    assertThat(response.tokenUsage().outputTokens()).isEqualTo(25);
                    assertThat(response.tokenUsage().totalTokens()).isEqualTo(40);
                    assertThat(LAST_GEMINI_API_KEY_HEADER.get()).isEqualTo(GEMINI_TEST_KEY);
                })
                .verifyComplete();
    }

    @Test
    void shouldHandleGroqProviderResponseAndExtractActualTokenUsage() {
        GroqProvider groqProvider = new GroqProvider(
                buildProperties("groq", GEMINI_TEST_KEY, GROQ_TEST_KEY, 1000),
                new LlmWebClientSupport(),
                WebClient.builder()
        );
        LlmRequest request = new LlmRequest("Explain Java records", "", "req-groq-1", "emp-2", "tenant-2", 0.2);

        StepVerifier.create(groqProvider.generateResponse(request))
                .assertNext(response -> {
                    assertThat(response.provider()).isEqualTo("groq");
                    assertThat(response.model()).isEqualTo("llama-3.3-70b-versatile");
                    assertThat(response.content()).isEqualTo("Groq response for: Explain Java records");
                    assertThat(response.tokenUsage().status()).isEqualTo(TokenUsage.STATUS_REPORTED);
                    assertThat(response.tokenUsage().inputTokens()).isEqualTo(11);
                    assertThat(response.tokenUsage().outputTokens()).isEqualTo(19);
                    assertThat(response.tokenUsage().totalTokens()).isEqualTo(30);
                    assertThat(LAST_GROQ_AUTH_HEADER.get()).isEqualTo("Bearer " + GROQ_TEST_KEY);
                })
                .verifyComplete();
    }

    @Test
    void shouldMarkTokenUsageAsUnknownWhenProviderOmitsUsage() {
        MOCK_MODE.set("NO_USAGE");
        GroqProvider groqProvider = new GroqProvider(
                buildProperties("groq", GEMINI_TEST_KEY, GROQ_TEST_KEY, 1000),
                new LlmWebClientSupport(),
                WebClient.builder()
        );
        LlmRequest request = new LlmRequest("Explain WebFlux", "", "req-no-usage", "emp-3", "tenant-1", 0.2);

        StepVerifier.create(groqProvider.generateResponse(request))
                .assertNext(response -> {
                    assertThat(response.tokenUsage().status()).isEqualTo(TokenUsage.STATUS_UNKNOWN);
                    assertThat(response.tokenUsage().inputTokens()).isNull();
                    assertThat(response.tokenUsage().outputTokens()).isNull();
                    assertThat(response.tokenUsage().totalTokens()).isNull();
                })
                .verifyComplete();
    }

    @Test
    void shouldSelectProviderByConfigurationAndRejectUnsupportedProvider() {
        LlmWebClientSupport support = new LlmWebClientSupport();
        LlmProperties groqProps = buildProperties("groq", GEMINI_TEST_KEY, GROQ_TEST_KEY, 1000);
        LlmService groqService = new LlmService(
                groqProps,
                List.of(
                        new GeminiProvider(groqProps, support, WebClient.builder()),
                        new GroqProvider(groqProps, support, WebClient.builder())
                )
        );
        LlmRequest request = new LlmRequest("Provider routing check", "", "req-sel-1", "emp-1", "tenant-1", 0.2);

        StepVerifier.create(groqService.generateResponse(request))
                .assertNext(response -> assertThat(response.provider()).isEqualTo("groq"))
                .verifyComplete();
        assertThat(GROQ_CALLS.get()).isEqualTo(1);
        assertThat(GEMINI_CALLS.get()).isZero();

        LlmProperties unknownProps = buildProperties("unsupported", GEMINI_TEST_KEY, GROQ_TEST_KEY, 1000);
        LlmService badService = new LlmService(
                unknownProps,
                List.of(new GeminiProvider(unknownProps, support, WebClient.builder()))
        );
        StepVerifier.create(badService.generateResponse(request))
                .expectError(LlmConfigurationException.class)
                .verify();
    }

    @Test
    void shouldRejectInvalidApiCredentialsWithoutLeakingKeyOrCaching() throws JOSEException {
        MOCK_MODE.set("UNAUTHORIZED");
        String token = createValidJwt("emp-llm-auth", "tenant-llm", List.of("DEVELOPER"));

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Auth failure test\"}")
                .exchange()
                .expectStatus().isEqualTo(502)
                .expectBody()
                .jsonPath("$.status").isEqualTo(502)
                .jsonPath("$.provider").isEqualTo("gemini")
                .consumeWith(result -> {
                    String body = new String(result.getResponseBody(), StandardCharsets.UTF_8);
                    assertThat(body).doesNotContain(GEMINI_TEST_KEY);
                });

        // Second request must not hit cache because failed requests are never cached
        MOCK_MODE.set("OK");
        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Auth failure test\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-Cache", "MISS");
    }

    @Test
    void shouldHandleProviderTimeoutAndNotCacheFailure() throws JOSEException {
        MOCK_MODE.set("SLOW");
        String token = createValidJwt("emp-llm-timeout", "tenant-llm", List.of("DEVELOPER"));

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Timeout test prompt\"}")
                .exchange()
                .expectStatus().isEqualTo(504)
                .expectBody()
                .jsonPath("$.status").isEqualTo(504)
                .jsonPath("$.provider").isEqualTo("gemini");

        MOCK_MODE.set("OK");
        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Timeout test prompt\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-Cache", "MISS");
    }

    @Test
    void shouldHandleProviderRateLimitAndNotCacheFailure() throws JOSEException {
        MOCK_MODE.set("RATE_LIMIT");
        String token = createValidJwt("emp-llm-429", "tenant-llm", List.of("DEVELOPER"));

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Rate limit upstream test\"}")
                .exchange()
                .expectStatus().isEqualTo(429)
                .expectBody()
                .jsonPath("$.status").isEqualTo(429)
                .jsonPath("$.provider").isEqualTo("gemini");

        MOCK_MODE.set("OK");
        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"prompt\":\"Rate limit upstream test\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-Cache", "MISS");
    }

    @Test
    void shouldSendSanitizedPromptCacheSuccessfulResponseAndPersistTokenUsage() throws Exception {
        String token = createValidJwt("emp-llm-e2e", "tenant-llm", List.of("DEVELOPER"));
        String rawAwsKey = "AKIAIOSFODNN7EXAMPLE";
        String rawEmail = "sec@zenotech.com";
        String rawPrompt = "Analyze key " + rawAwsKey + " owned by " + rawEmail;
        String payload = OBJECT_MAPPER.writeValueAsString(Map.of("prompt", rawPrompt));

        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .header("X-Request-Id", "req-llm-e2e-1")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-Cache", "MISS")
                .expectBody()
                .jsonPath("$.provider").isEqualTo("gemini")
                .jsonPath("$.model").isEqualTo("gemini-2.0-flash")
                .jsonPath("$.cached").isEqualTo(false)
                .jsonPath("$.tokenUsage.status").isEqualTo("REPORTED")
                .jsonPath("$.tokenUsage.inputTokens").isEqualTo(15)
                .jsonPath("$.tokenUsage.outputTokens").isEqualTo(25)
                .jsonPath("$.tokenUsage.totalTokens").isEqualTo(40)
                .consumeWith(result -> {
                    String responseBody = new String(result.getResponseBody(), StandardCharsets.UTF_8);
                    assertThat(responseBody)
                            .contains("[REDACTED_AWS_KEY]")
                            .contains("[REDACTED_EMAIL]")
                            .doesNotContain(rawAwsKey)
                            .doesNotContain(rawEmail);
                });

        assertThat(GEMINI_CALLS.get()).isEqualTo(1);
        assertThat(LAST_GEMINI_BODY.get())
                .contains("[REDACTED_AWS_KEY]")
                .contains("[REDACTED_EMAIL]")
                .doesNotContain(rawAwsKey)
                .doesNotContain(rawEmail);

        List<TokenUsageRecord> usageRecords = tokenUsageRepository.findByRequestId("req-llm-e2e-1").collectList().block();
        assertThat(usageRecords).hasSize(1);
        TokenUsageRecord savedUsage = usageRecords.getFirst();
        assertThat(savedUsage.provider()).isEqualTo("gemini");
        assertThat(savedUsage.model()).isEqualTo("gemini-2.0-flash");
        assertThat(savedUsage.employeeId()).isEqualTo("emp-llm-e2e");
        assertThat(savedUsage.tenantId()).isEqualTo("tenant-llm");
        assertThat(savedUsage.inputTokens()).isEqualTo(15);
        assertThat(savedUsage.outputTokens()).isEqualTo(25);
        assertThat(savedUsage.totalTokens()).isEqualTo(40);
        assertThat(savedUsage.usageStatus()).isEqualTo(TokenUsage.STATUS_REPORTED);

        // Second identical request should hit Redis cache without calling Gemini again
        webTestClient.post()
                .uri("/api/v1/ai/chat")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .header("X-Request-Id", "req-llm-e2e-2")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-Cache", "HIT")
                .expectBody()
                .jsonPath("$.cached").isEqualTo(true)
                .jsonPath("$.requestId").isEqualTo("req-llm-e2e-2");

        assertThat(GEMINI_CALLS.get()).isEqualTo(1);
    }

    @Test
    void shouldMapDirectProviderErrorTypesCorrectly() {
        LlmWebClientSupport support = new LlmWebClientSupport();
        LlmProperties missingKeyProps = buildProperties("gemini", "", "", 1000);
        GeminiProvider noKeyProvider = new GeminiProvider(missingKeyProps, support, WebClient.builder());
        LlmRequest request = new LlmRequest("Hello", "", "req-err-1", "emp-1", "tenant-1", 0.2);

        StepVerifier.create(noKeyProvider.generateResponse(request))
                .expectError(LlmAuthenticationException.class)
                .verify();

        MOCK_MODE.set("RATE_LIMIT");
        GeminiProvider rateLimitProvider = new GeminiProvider(
                buildProperties("gemini", GEMINI_TEST_KEY, GROQ_TEST_KEY, 1000),
                support,
                WebClient.builder()
        );
        StepVerifier.create(rateLimitProvider.generateResponse(request))
                .expectError(LlmRateLimitException.class)
                .verify();

        MOCK_MODE.set("SLOW");
        GeminiProvider timeoutProvider = new GeminiProvider(
                buildProperties("gemini", GEMINI_TEST_KEY, GROQ_TEST_KEY, 150),
                support,
                WebClient.builder()
        );
        StepVerifier.create(timeoutProvider.generateResponse(request))
                .expectError(LlmTimeoutException.class)
                .verify();
    }

    private LlmProperties buildProperties(
            String provider,
            String geminiKey,
            String groqKey,
            long responseTimeoutMs
    ) {
        String baseUrl = "http://127.0.0.1:" + MOCK_LLM_SERVER.port();
        return new LlmProperties(
                provider,
                "",
                1000,
                responseTimeoutMs,
                0.2,
                new ProviderEndpoint(geminiKey, baseUrl, "gemini-2.0-flash"),
                new ProviderEndpoint(groqKey, baseUrl, "llama-3.3-70b-versatile")
        );
    }

    private static DisposableServer startMockLlmServer() {
        return HttpServer.create()
                .host("127.0.0.1")
                .port(0)
                .route(routes -> routes
                        .post("/v1beta/models/{model}", (request, response) ->
                                request.receive()
                                        .aggregate()
                                        .asString(StandardCharsets.UTF_8)
                                        .defaultIfEmpty("{}")
                                        .flatMap(body -> {
                                            GEMINI_CALLS.incrementAndGet();
                                            LAST_GEMINI_BODY.set(body);
                                            LAST_GEMINI_API_KEY_HEADER.set(request.requestHeaders().get("x-goog-api-key"));
                                            return respondForMode(body, true, response);
                                        }))
                        .post("/openai/v1/chat/completions", (request, response) ->
                                request.receive()
                                        .aggregate()
                                        .asString(StandardCharsets.UTF_8)
                                        .defaultIfEmpty("{}")
                                        .flatMap(body -> {
                                            GROQ_CALLS.incrementAndGet();
                                            LAST_GROQ_BODY.set(body);
                                            LAST_GROQ_AUTH_HEADER.set(request.requestHeaders().get(HttpHeaders.AUTHORIZATION));
                                            return respondForMode(body, false, response);
                                        })))
                .bindNow();
    }

    private static Mono<Void> respondForMode(
            String requestBody,
            boolean isGemini,
            reactor.netty.http.server.HttpServerResponse response
    ) {
        String mode = MOCK_MODE.get();
        if ("UNAUTHORIZED".equals(mode)) {
            return response.status(401).sendString(Mono.just("{\"error\":\"invalid api key\"}")).then();
        }
        if ("RATE_LIMIT".equals(mode)) {
            return response.status(429).sendString(Mono.just("{\"error\":\"rate limit exceeded\"}")).then();
        }
        if ("SLOW".equals(mode)) {
            return Mono.delay(Duration.ofMillis(700))
                    .then(response.status(200).sendString(Mono.just("{}")).then());
        }

        String promptText = extractPrompt(requestBody, isGemini);
        String json = buildSuccessJson(promptText, isGemini, !"NO_USAGE".equals(mode));
        return response
                .status(200)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .sendString(Mono.just(json))
                .then();
    }

    private static String extractPrompt(String requestBody, boolean isGemini) {
        try {
            JsonNode root = OBJECT_MAPPER.readTree(requestBody);
            if (isGemini) {
                return root.path("contents").get(0).path("parts").get(0).path("text").asText();
            }
            return root.path("messages").get(0).path("content").asText();
        } catch (Exception ex) {
            return "";
        }
    }

    private static String buildSuccessJson(String promptText, boolean isGemini, boolean includeUsage) {
        try {
            if (isGemini) {
                Map<String, Object> payload = includeUsage
                        ? Map.of(
                                "candidates", List.of(Map.of("content", Map.of("parts", List.of(Map.of("text", "Gemini response for: " + promptText))))),
                                "usageMetadata", Map.of("promptTokenCount", 15, "candidatesTokenCount", 25, "totalTokenCount", 40)
                        )
                        : Map.of(
                                "candidates", List.of(Map.of("content", Map.of("parts", List.of(Map.of("text", "Gemini response for: " + promptText)))))
                        );
                return OBJECT_MAPPER.writeValueAsString(payload);
            }
            Map<String, Object> payload = includeUsage
                    ? Map.of(
                            "choices", List.of(Map.of("message", Map.of("content", "Groq response for: " + promptText))),
                            "usage", Map.of("prompt_tokens", 11, "completion_tokens", 19, "total_tokens", 30)
                    )
                    : Map.of(
                            "choices", List.of(Map.of("message", Map.of("content", "Groq response for: " + promptText)))
                    );
            return OBJECT_MAPPER.writeValueAsString(payload);
        } catch (Exception ex) {
            return "{}";
        }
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
}
