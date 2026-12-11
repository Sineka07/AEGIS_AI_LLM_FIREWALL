package com.zenotech.securitygateway.config;

import com.zenotech.securitygateway.service.ObservabilityService;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Autowired;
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
    private final ObservabilityService observabilityService;

    public RedisHealthIndicator(ReactiveRedisConnectionFactory connectionFactory) {
        this(connectionFactory, ObservabilityService.noop());
    }

    @Autowired
    public RedisHealthIndicator(
            ReactiveRedisConnectionFactory connectionFactory,
            ObservabilityService observabilityService
    ) {
        this.connectionFactory = connectionFactory;
        this.observabilityService = observabilityService;
    }

    @Override
    public Mono<Health> health() {
        return Mono.usingWhen(
                        Mono.fromSupplier(connectionFactory::getReactiveConnection),
                        connection -> connection.ping()
                                .timeout(PING_TIMEOUT)
                                .map(pong -> {
                                    observabilityService.updateRedisConnectivity(true);
                                    return Health.up()
                                            .withDetail("redis", "UP")
                                            .withDetail("ping", pong)
                                            .build();
                                }),
                        ReactiveRedisConnection::closeLater
                )
                .onErrorResume(ex -> {
                    observabilityService.updateRedisConnectivity(false);
                    return Mono.just(
                            Health.down()
                                    .withDetail("redis", "DOWN")
                                    .withDetail("error", ex.getClass().getSimpleName())
                                    .build()
                    );
                });
    }
}
