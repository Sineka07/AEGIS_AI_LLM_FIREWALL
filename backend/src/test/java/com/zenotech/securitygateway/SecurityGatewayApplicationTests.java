package com.zenotech.securitygateway;

import java.security.SecureRandom;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest
class SecurityGatewayApplicationTests {

    private static final String TEST_SECRET = generateEphemeralSecret();

    @DynamicPropertySource
    static void jwtProperties(DynamicPropertyRegistry registry) {
        registry.add("JWT_SECRET", () -> TEST_SECRET);
        registry.add("R2DBC_URL", () -> "r2dbc:h2:mem:///audit_app_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("FLYWAY_JDBC_URL", () -> "jdbc:h2:mem:audit_app_ctx;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        registry.add("DB_USERNAME", () -> "sa");
        registry.add("DB_PASSWORD", () -> "");
    }

    @Test
    void contextLoads() {
    }

    private static String generateEphemeralSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }
}
