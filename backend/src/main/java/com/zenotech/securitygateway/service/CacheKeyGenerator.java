package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.config.CacheConfiguration;
import com.zenotech.securitygateway.dto.CacheKeyInput;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

/**
 * Generates deterministic, collision-resistant SHA-256 Redis cache keys scoped by
 * tenant, employee, model, model configuration, system prompt version, and sanitized prompt.
 */
@Component
public class CacheKeyGenerator {

    private final CacheConfiguration cacheConfiguration;

    public CacheKeyGenerator(CacheConfiguration cacheConfiguration) {
        this.cacheConfiguration = cacheConfiguration;
    }

    /**
     * Computes a scoped SHA-256 cache key for the supplied {@link CacheKeyInput}.
     *
     * @param input verified identity, model context, and sanitized prompt
     * @return Redis cache key prefixed with {@link CacheConfiguration#keyPrefix()}
     */
    public String generateKey(CacheKeyInput input) {
        if (input == null) {
            throw new IllegalArgumentException("CacheKeyInput must not be null.");
        }

        String canonicalModelConfig = input.modelConfiguration().entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .collect(Collectors.joining("&"));

        StringBuilder canonicalPayload = new StringBuilder();
        appendLengthPrefixed(canonicalPayload, "tenant", input.tenantId());
        appendLengthPrefixed(canonicalPayload, "employee", input.employeeId());
        appendLengthPrefixed(canonicalPayload, "provider", input.provider());
        appendLengthPrefixed(canonicalPayload, "model", input.model());
        appendLengthPrefixed(canonicalPayload, "config", canonicalModelConfig);
        appendLengthPrefixed(canonicalPayload, "sysver", input.systemPromptVersion());
        appendLengthPrefixed(canonicalPayload, "prompt", input.sanitizedPrompt());

        String digestHex = sha256Hex(canonicalPayload.toString());
        return cacheConfiguration.keyPrefix() + digestHex;
    }

    private void appendLengthPrefixed(StringBuilder builder, String label, String value) {
        builder.append(label)
                .append(':')
                .append(value.length())
                .append(':')
                .append(value)
                .append('|');
    }

    private String sha256Hex(String payload) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(payload.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashBytes);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is unavailable.", ex);
        }
    }
}
