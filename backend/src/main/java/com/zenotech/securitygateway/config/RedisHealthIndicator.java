package com.zenotech.securitygateway.config;

import java.time.Duration;
import org.springframework.boot.actuate.health.Health;
import org.springframework.boot.actuate.health.ReactiveHealthIndicator;
import org.springframework.data.redis.connection.ReactiveRedisConnection;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Reactive Actuator health indicator verifying Redis connectivity via non-blocking {@code PING}.
 */
@Component("redisReactiveHealthIndicator")
public class RedisHealthIndicator implements ReactiveHealthIndicator {

    private static final Duration PING_TIMEOUT = Duration.ofSeconds(2);

    private final ReactiveRedisConnectionFactory connectionFactory;

    public RedisHealthIndicator(ReactiveRedisConnectionFactory connectionFactory) {
        this.connectionFactory = connectionFactory;
    }

    @Override
    public Mono<Health> health() {
        return Mono.usingWhen(
                        Mono.fromSupplier(connectionFactory::getReactiveConnection),
                        connection -> connection.ping()
                                .timeout(PING_TIMEOUT)
                                .map(pong -> Health.up()
                                        .withDetail("redis", "UP")
                                        .withDetail("ping", pong)
                                        .build()),
                        ReactiveRedisConnection::closeLater
                )
                .onErrorResume(ex -> Mono.just(
                        Health.down()
                                .withDetail("redis", "DOWN")
                                .withDetail("error", ex.getClass().getSimpleName())
                                .build()
                ));
    }
}
