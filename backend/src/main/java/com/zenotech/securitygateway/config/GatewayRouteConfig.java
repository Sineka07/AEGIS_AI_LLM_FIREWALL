package com.zenotech.securitygateway.config;

import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;

/**
 * Spring Cloud Gateway route configuration for AI endpoints.
 */
@Configuration
public class GatewayRouteConfig {

    /**
     * Matches {@code POST /api/v1/ai/chat} so Spring Cloud Gateway invokes
     * {@link com.zenotech.securitygateway.filter.RateLimitFilter} and
     * {@link com.zenotech.securitygateway.filter.AiGatewayFilter}, which handles
     * sanitization, caching, and external LLM provider calls.
     *
     * @param builder Spring Cloud Gateway route builder
     * @return configured {@link RouteLocator}
     */
    @Bean
    public RouteLocator aiGatewayRoutes(RouteLocatorBuilder builder) {
        return builder.routes()
                .route("ai-chat-route", route -> route
                        .path("/api/v1/ai/chat")
                        .and()
                        .method(HttpMethod.POST)
                        .uri("no://op"))
                .build();
    }
}
