package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.config.LlmProperties;
import com.zenotech.securitygateway.dto.LlmRequest;
import com.zenotech.securitygateway.dto.LlmResponse;
import com.zenotech.securitygateway.exception.LlmProviderException.LlmConfigurationException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * Orchestrates provider selection from configuration and delegates sanitized completion requests
 * to the active {@link LlmProvider}.
 */
@Service
public class LlmService {

    private final LlmProperties properties;
    private final Map<String, LlmProvider> providers;

    public LlmService(LlmProperties properties, List<LlmProvider> providerList) {
        this.properties = properties;
        this.providers = providerList.stream()
                .collect(Collectors.toUnmodifiableMap(
                        provider -> provider.providerName().toLowerCase(Locale.ROOT),
                        Function.identity()
                ));
    }

    /**
     * Returns the active provider key configured via {@code LLM_PROVIDER}.
     */
    public String activeProviderName() {
        return properties.provider();
    }

    /**
     * Resolves the active model name for the configured provider.
     */
    public String activeModelName() {
        return getActiveProvider().resolveModel(null);
    }

    /**
     * Returns the configured sampling temperature used for model configuration cache keying.
     */
    public double configuredTemperature() {
        return properties.temperature();
    }

    /**
     * Executes a completion request against the configured {@link LlmProvider}.
     *
     * @param request sanitized prompt request
     * @return {@link Mono} emitting normalized {@link LlmResponse}
     */
    public Mono<LlmResponse> generateResponse(LlmRequest request) {
        return Mono.defer(() -> getActiveProvider().generateResponse(request));
    }

    private LlmProvider getActiveProvider() {
        String selected = properties.provider().toLowerCase(Locale.ROOT);
        LlmProvider provider = providers.get(selected);
        if (provider == null) {
            throw new LlmConfigurationException(
                    selected,
                    "Unsupported LLM provider configured: '" + selected + "'."
            );
        }
        return provider;
    }
}
