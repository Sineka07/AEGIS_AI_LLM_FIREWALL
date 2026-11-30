package com.zenotech.securitygateway.config;

import io.r2dbc.spi.ConnectionFactory;
import java.time.Duration;
import org.springframework.boot.actuate.health.Health;
import org.springframework.boot.actuate.health.ReactiveHealthIndicator;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Reactive Actuator health indicator verifying PostgreSQL R2DBC connectivity via non-blocking {@code SELECT 1}.
 */
@Component("r2dbcReactiveHealthIndicator")
public class DatabaseHealthIndicator implements ReactiveHealthIndicator {

    private static final Duration HEALTH_QUERY_TIMEOUT = Duration.ofSeconds(2);

    private final DatabaseClient databaseClient;

    public DatabaseHealthIndicator(ConnectionFactory connectionFactory) {
        this.databaseClient = DatabaseClient.create(connectionFactory);
    }

    @Override
    public Mono<Health> health() {
        return databaseClient.sql("SELECT 1")
                .fetch()
                .first()
                .timeout(HEALTH_QUERY_TIMEOUT)
                .map(row -> Health.up()
                        .withDetail("database", "PostgreSQL (R2DBC)")
                        .withDetail("validationQuery", "SELECT 1")
                        .build())
                .switchIfEmpty(Mono.just(Health.up()
                        .withDetail("database", "PostgreSQL (R2DBC)")
                        .build()))
                .onErrorResume(ex -> Mono.just(
                        Health.down()
                                .withDetail("database", "PostgreSQL (R2DBC)")
                                .withDetail("error", ex.getClass().getSimpleName())
                                .build()
                ));
    }
}
