package com.zenotech.securitygateway.controller;

import com.zenotech.securitygateway.dto.AiRequest;
import jakarta.validation.Valid;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Temporary downstream test controller used to verify that requests forwarded from
 * {@code POST /api/v1/ai/chat} arrive with sanitized prompts.
 */
@RestController
@RequestMapping("/internal/ai")
public class AiDownstreamTestController {

    /**
     * Accepts the sanitized {@link AiRequest} forwarded by Spring Cloud Gateway.
     *
     * @param request sanitized request payload
     * @return HTTP 200 OK echoing the sanitized prompt received downstream
     */
    @PostMapping("/downstream")
    public Mono<ResponseEntity<Map<String, Object>>> receiveSanitizedPrompt(
            @Valid @RequestBody AiRequest request
    ) {
        return Mono.just(ResponseEntity.ok(Map.of(
                "status", "ACCEPTED",
                "sanitizedPrompt", request.prompt()
        )));
    }
}
