package com.zenotech.securitygateway.security;

import java.util.List;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Extracts verified employee and tenant identity exclusively from the authenticated JWT principal.
 * Client-supplied identity headers are intentionally ignored.
 */
@Component
public class JwtIdentityExtractor {

    private static final List<String> TENANT_CLAIM_NAMES = List.of("tenant_id", "tenantId", "tenant");
    private static final String DEFAULT_TENANT = "default";
    private static final String REQUEST_ID_HEADER = "X-Request-Id";

    /**
     * Resolves a stable correlation identifier from {@code X-Request-Id} or the Netty request ID.
     *
     * @param request incoming reactive HTTP request
     * @return non-blank request identifier
     */
    public String resolveRequestId(ServerHttpRequest request) {
        String headerRequestId = request.getHeaders().getFirst(REQUEST_ID_HEADER);
        return (headerRequestId != null && !headerRequestId.isBlank())
                ? headerRequestId.trim()
                : request.getId();
    }

    /**
     * Extracts {@link AuthenticatedIdentity} from the reactive {@link ServerWebExchange} principal.
     *
     * @param exchange current server exchange authenticated by {@code SecurityWebFilterChain}
     * @return {@link Mono} emitting the verified tenant and employee identity
     */
    public Mono<AuthenticatedIdentity> extractFromExchange(ServerWebExchange exchange) {
        return exchange.getPrincipal()
                .filter(JwtAuthenticationToken.class::isInstance)
                .cast(JwtAuthenticationToken.class)
                .flatMap(auth -> {
                    Jwt jwt = auth.getToken();
                    String employeeId = jwt.getSubject();
                    if (employeeId == null || employeeId.isBlank()) {
                        return Mono.error(new IllegalStateException("Authenticated JWT is missing subject claim."));
                    }
                    String tenantId = extractTenantId(jwt);
                    return Mono.just(new AuthenticatedIdentity(tenantId, employeeId.trim()));
                })
                .switchIfEmpty(Mono.error(new IllegalStateException("Authenticated JWT principal is missing.")));
    }

    private String extractTenantId(Jwt jwt) {
        for (String claimName : TENANT_CLAIM_NAMES) {
            String value = jwt.getClaimAsString(claimName);
            if (value != null && !value.isBlank()) {
                return value.trim();
            }
        }
        return DEFAULT_TENANT;
    }

    /**
     * Verified caller identity extracted from a validated JWT.
     *
     * @param tenantId   tenant identifier from JWT claims
     * @param employeeId employee identifier from the JWT {@code sub} claim
     */
    public record AuthenticatedIdentity(String tenantId, String employeeId) {
    }
}
