package com.zenotech.securitygateway.security;

import com.zenotech.securitygateway.service.GatewayTracing;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import reactor.core.publisher.Mono;

 * 
/**
 * 
 * Converts a validated {@link Jwt} into a reactive {@link JwtAuthenticationToken},
 * reading employee identity from the {@code sub} claim and roles from the {@code roles} claim.
 */
public class EmployeeJwtAuthenticationConverter implements Converter<Jwt, Mono<AbstractAuthenticationToken>> {

    private static final String ROLES_CLAIM = "roles";

    private final GatewayTracing gatewayTracing;

    public EmployeeJwtAuthenticationConverter() {
        this(GatewayTracing.noop());
    }

    public EmployeeJwtAuthenticationConverter(GatewayTracing gatewayTracing) {
        this.gatewayTracing = gatewayTracing != null ? gatewayTracing : GatewayTracing.noop();
    }

    @Override
    public Mono<AbstractAuthenticationToken> convert(Jwt jwt) {
        return gatewayTracing.traceMono("jwt.authentication", Map.of(), () -> {
            Collection<GrantedAuthority> authorities = extractRoles(jwt.getClaim(ROLES_CLAIM))
                    .map(EmployeeRole::authority)
                    .<GrantedAuthority>map(SimpleGrantedAuthority::new)
                    .distinct()
                    .toList();

            gatewayTracing.tagCurrentSpan("aegis.auth.role_count", String.valueOf(authorities.size()));
            return Mono.just(new JwtAuthenticationToken(jwt, authorities, jwt.getSubject()));
        });
    }

    private Stream<EmployeeRole> extractRoles(Object rolesClaim) {
        List<String> rawValues = switch (rolesClaim) {
            case Collection<?> collection -> collection.stream()
                    .filter(String.class::isInstance)
                    .map(String.class::cast)
                    .toList();
            case String singleOrDelimited -> Arrays.stream(singleOrDelimited.split("[,\\s]+"))
                    .filter(token -> !token.isBlank())
                    .toList();
            case null, default -> Collections.emptyList();
        };

        return rawValues.stream()
                .map(EmployeeRole::fromClaimValue)
                .flatMap(Optional::stream);
    }
}
