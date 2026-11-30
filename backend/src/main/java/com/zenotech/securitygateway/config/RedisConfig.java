package com.zenotech.securitygateway.config;

import java.time.Clock;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.data.redis.serializer.RedisSerializationContext;
import org.springframework.data.redis.serializer.StringRedisSerializer;

/**
 * Configures reactive Redis operations, string serialization, and Lua rate-limiting script beans.
 */
@Configuration
@EnableConfigurationProperties({RateLimitProperties.class, CacheConfiguration.class})
public class RedisConfig {

    /**
     * Creates a UTF-8 string-serialized {@link ReactiveRedisTemplate} for rate limiting and response caching.
     *
     * @param connectionFactory reactive Lettuce connection factory configured from environment properties
     * @return configured {@link ReactiveRedisTemplate}
     */
    @Bean
    public ReactiveRedisTemplate<String, String> reactiveRedisTemplate(
            ReactiveRedisConnectionFactory connectionFactory
    ) {
        StringRedisSerializer serializer = new StringRedisSerializer();
        RedisSerializationContext<String, String> context = RedisSerializationContext
                .<String, String>newSerializationContext(serializer)
                .key(serializer)
                .value(serializer)
                .hashKey(serializer)
                .hashValue(serializer)
                .build();
        return new ReactiveRedisTemplate<>(connectionFactory, context);
    }

    /**
     * Loads the atomic sliding-window rate-limiting Lua script.
     *
     * @return compiled {@link RedisScript} returning {@code allowed:remaining:resetMs}
     */
    @Bean
    public RedisScript<String> slidingWindowRateLimitScript() {
        return RedisScript.of(
                new ClassPathResource("lua/rate_limit_sliding_window.lua"),
                String.class
        );
    }

    /**
     * Provides the system UTC clock for rolling-window timestamp calculations.
     *
     * @return UTC {@link Clock}
     */
    @Bean
    public Clock gatewayClock() {
        return Clock.systemUTC();
    }
}
