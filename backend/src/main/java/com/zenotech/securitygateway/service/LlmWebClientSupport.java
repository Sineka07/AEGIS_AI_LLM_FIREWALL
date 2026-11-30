package com.zenotech.securitygateway.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.zenotech.securitygateway.config.LlmProperties;
import com.zenotech.securitygateway.exception.LlmProviderException;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmAuthenticationException;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmConfigurationException;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmRateLimitException;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmTimeoutException;
import io.netty.channel.ChannelOption;
import io.netty.channel.ConnectTimeoutException;
import io.netty.handler.timeout.ReadTimeoutException;
import java.util.concurrent.TimeoutException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;

/**
 * Shared non-blocking {@link WebClient} builder and error mapper for external LLM providers.
 * Never logs or forwards API keys or raw prompts in exceptions.
 */
@Component
public class LlmWebClientSupport {

    /**
     * Creates a timeout-configured reactive {@link WebClient} for a provider base URL.
     */
    public WebClient buildClient(WebClient.Builder webClientBuilder, LlmProperties properties, String baseUrl) {
        if (baseUrl == null || baseUrl.isBlank()) {
            throw new LlmConfigurationException("llm", "Provider base URL must not be blank.");
        }
        HttpClient httpClient = HttpClient.create()
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, Math.toIntExact(properties.connectTimeoutMs()))
                .responseTimeout(properties.responseTimeout());

        return webClientBuilder.clone()
                .baseUrl(baseUrl)
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .build();
    }

    /**
     * Validates that the configured API key is present before initiating an upstream call.
     */
    public String requireApiKey(String providerName, String apiKey) {
        if (apiKey == null || apiKey.isBlank()) {
            throw new LlmAuthenticationException(
                    providerName,
                    "API key for provider '" + providerName + "' is not configured."
            );
        }
        return apiKey;
    }

    /**
     * Maps non-2xx provider HTTP responses to typed {@link LlmProviderException} instances
     * without exposing upstream error payloads or credentials.
     */
    public Mono<? extends Throwable> mapHttpError(String providerName, ClientResponse response) {
        HttpStatusCode status = response.statusCode();
        return response.releaseBody().then(Mono.defer(() -> {
            if (status.value() == HttpStatus.UNAUTHORIZED.value()
                    || status.value() == HttpStatus.FORBIDDEN.value()) {
                return Mono.error(new LlmAuthenticationException(
                        providerName,
                        "Upstream authentication failed for provider '" + providerName + "'."
                ));
            }
            if (status.value() == HttpStatus.TOO_MANY_REQUESTS.value()) {
                return Mono.error(new LlmRateLimitException(
                        providerName,
                        "Upstream rate limit exceeded for provider '" + providerName + "'."
                ));
            }
            return Mono.error(new LlmProviderException(
                    providerName,
                    HttpStatus.BAD_GATEWAY,
                    "Upstream provider '" + providerName + "' returned HTTP " + status.value() + "."
            ));
        }));
    }

    /**
     * Maps network or reactive timeout failures into {@link LlmTimeoutException} or {@link LlmProviderException}.
     */
    public Throwable mapTransportError(String providerName, Throwable throwable) {
        if (throwable instanceof LlmProviderException) {
            return throwable;
        }
        if (isTimeoutCause(throwable)) {
            return new LlmTimeoutException(
                    providerName,
                    "Upstream request to provider '" + providerName + "' timed out.",
                    throwable
            );
        }
        return new LlmProviderException(
                providerName,
                HttpStatus.BAD_GATEWAY,
                "Failed to communicate with provider '" + providerName + "'.",
                throwable
        );
    }

    /**
     * Extracts an optional integer field from a JSON node without estimating missing values.
     */
    public Integer readOptionalInt(JsonNode node, String fieldName) {
        if (node == null || !node.has(fieldName) || node.get(fieldName).isNull()) {
            return null;
        }
        JsonNode value = node.get(fieldName);
        return value.isNumber() ? value.asInt() : null;
    }

    private boolean isTimeoutCause(Throwable throwable) {
        Throwable current = throwable;
        while (current != null) {
            if (current instanceof TimeoutException
                    || current instanceof ReadTimeoutException
                    || current instanceof ConnectTimeoutException) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }
}
