package com.zenotech.securitygateway.exception;

import org.springframework.http.HttpStatus;

/**
 * Base exception for external LLM provider communication, configuration, and response errors.
 * Error messages intentionally omit API credentials and prompt contents.
 */
public class LlmProviderException extends RuntimeException {

    private final String provider;
    private final HttpStatus httpStatus;

    public LlmProviderException(String provider, HttpStatus httpStatus, String message) {
        super(message);
        this.provider = provider;
        this.httpStatus = httpStatus;
    }

    public LlmProviderException(String provider, HttpStatus httpStatus, String message, Throwable cause) {
        super(message, cause);
        this.provider = provider;
        this.httpStatus = httpStatus;
    }

    public String provider() {
        return provider;
    }

    public HttpStatus httpStatus() {
        return httpStatus;
    }

    public static final class LlmAuthenticationException extends LlmProviderException {
        public LlmAuthenticationException(String provider, String message) {
            super(provider, HttpStatus.BAD_GATEWAY, message);
        }
    }

    public static final class LlmRateLimitException extends LlmProviderException {
        public LlmRateLimitException(String provider, String message) {
            super(provider, HttpStatus.TOO_MANY_REQUESTS, message);
        }
    }

    public static final class LlmTimeoutException extends LlmProviderException {
        public LlmTimeoutException(String provider, String message, Throwable cause) {
            super(provider, HttpStatus.GATEWAY_TIMEOUT, message, cause);
        }
    }

    public static final class LlmConfigurationException extends LlmProviderException {
        public LlmConfigurationException(String provider, String message) {
            super(provider, HttpStatus.SERVICE_UNAVAILABLE, message);
        }
    }
}
