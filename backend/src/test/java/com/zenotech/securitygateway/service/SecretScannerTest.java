package com.zenotech.securitygateway.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.zenotech.securitygateway.dto.SecretDetectionResult;
import com.zenotech.securitygateway.dto.SecretType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.test.StepVerifier;

class SecretScannerTest {

    private SecretScannerService scannerService;

    @BeforeEach
    void setUp() {
        scannerService = new SecretScannerService();
    }

    @Test
    void shouldRedactAwsAccessKeyId() {
        String prompt = "Use key AKIAIOSFODNN7EXAMPLE for S3 access.";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt()).isEqualTo("Use key [REDACTED_AWS_KEY] for S3 access.");
        assertThat(result.detectionCount()).isEqualTo(1);
        assertThat(result.detectedTypes()).containsExactly(SecretType.AWS_KEY);
        assertThat(result.hasDetections()).isTrue();
    }

    @Test
    void shouldNotTreatInvalidAkiaStringsAsAwsAccessKeys() {
        String prompt = "AKIATOOL is short, AKIA12345678901234567 is 21 chars, akiaiosfodnn7example is lowercase.";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt()).isEqualTo(prompt);
        assertThat(result.detectionCount()).isZero();
        assertThat(result.detectedTypes()).isEmpty();
        assertThat(result.hasDetections()).isFalse();
    }

    @Test
    void shouldRedactAwsSecretKeyAssignment() {
        String prompt = "aws_secret_access_key = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt()).isEqualTo("aws_secret_access_key = \"[REDACTED_AWS_SECRET]\"");
        assertThat(result.detectionCount()).isEqualTo(1);
        assertThat(result.detectedTypes()).containsExactly(SecretType.AWS_SECRET);
    }

    @Test
    void shouldRedactEmailAddresses() {
        String prompt = "Send the security audit report to alice.sharma@zenotech.com and bob+sec@corp.co.in.";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt())
                .isEqualTo("Send the security audit report to [REDACTED_EMAIL] and [REDACTED_EMAIL].");
        assertThat(result.detectionCount()).isEqualTo(2);
        assertThat(result.detectedTypes()).containsExactly(SecretType.EMAIL);
    }

    @Test
    void shouldRedactIndianPanNumber() {
        String prompt = "Employee tax identifier is ABCDE1234F on the onboarding form.";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt())
                .isEqualTo("Employee tax identifier is [REDACTED_PAN] on the onboarding form.");
        assertThat(result.detectionCount()).isEqualTo(1);
        assertThat(result.detectedTypes()).containsExactly(SecretType.PAN);
    }

    @Test
    void shouldNotMatchMalformedPanNumbers() {
        String prompt = "Codes ABCD1234F, ABCDE12345F, and abcde1234f are not valid PANs.";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt()).isEqualTo(prompt);
        assertThat(result.detectionCount()).isZero();
        assertThat(result.detectedTypes()).isEmpty();
    }

    @Test
    void shouldRedactPasswordAssignmentsWithoutMatchingProse() {
        String prompt = "How do I reset my password? Temporary config: db_password=\"S3cr3tP@ss!\"";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt())
                .isEqualTo("How do I reset my password? Temporary config: db_password=\"[REDACTED_PASSWORD]\"");
        assertThat(result.detectionCount()).isEqualTo(1);
        assertThat(result.detectedTypes()).containsExactly(SecretType.PASSWORD);
    }

    @Test
    void shouldRedactBearerTokensAndProviderApiKeys() {
        String prompt = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJlbXAxIn0.signature123 "
                + "and OpenAI sk-proj-1234567890abcdefghij1234 and api_key=custom_secret_token_99";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt())
                .isEqualTo("Authorization: Bearer [REDACTED_API_TOKEN] "
                        + "and OpenAI [REDACTED_API_TOKEN] and api_key=[REDACTED_API_TOKEN]");
        assertThat(result.detectionCount()).isEqualTo(3);
        assertThat(result.detectedTypes()).containsExactly(SecretType.API_TOKEN);
    }

    @Test
    void shouldIgnoreEmptyAssignmentsAndNonTokenBearerProse() {
        String prompt = "The Bearer token flow uses password=\"\" and aws_secret_access_key=\"\".";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt()).isEqualTo(prompt);
        assertThat(result.detectionCount()).isZero();
        assertThat(result.detectedTypes()).isEmpty();
    }

    @Test
    void shouldHandleMultipleSecretsInSinglePromptWithoutOverlappingReplacements() {
        String prompt = "Contact dev@zenotech.com (PAN: ABCDE1234F). "
                + "Use AWS key AKIAIOSFODNN7EXAMPLE, "
                + "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY, "
                + "password=letmein123, "
                + "and Bearer tok_live_1234567890abcdef.";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt()).isEqualTo(
                "Contact [REDACTED_EMAIL] (PAN: [REDACTED_PAN]). "
                        + "Use AWS key [REDACTED_AWS_KEY], "
                        + "aws_secret_access_key=[REDACTED_AWS_SECRET], "
                        + "password=[REDACTED_PASSWORD], "
                        + "and Bearer [REDACTED_API_TOKEN]."
        );
        assertThat(result.detectionCount()).isEqualTo(6);
        assertThat(result.detectedTypes()).containsExactlyInAnyOrder(
                SecretType.EMAIL,
                SecretType.PAN,
                SecretType.AWS_KEY,
                SecretType.AWS_SECRET,
                SecretType.PASSWORD,
                SecretType.API_TOKEN
        );
        assertThat(result.sanitizedPrompt())
                .doesNotContain("dev@zenotech.com")
                .doesNotContain("ABCDE1234F")
                .doesNotContain("AKIAIOSFODNN7EXAMPLE")
                .doesNotContain("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
                .doesNotContain("letmein123")
                .doesNotContain("tok_live_1234567890abcdef");
    }

    @Test
    void shouldPreferHigherPriorityTypeWhenPatternsCouldOverlap() {
        String prompt = "api_key=AKIAIOSFODNN7EXAMPLE and password=alice@zenotech.com";

        SecretDetectionResult result = scannerService.scanAndRedact(prompt);

        assertThat(result.sanitizedPrompt())
                .isEqualTo("api_key=[REDACTED_AWS_KEY] and password=[REDACTED_PASSWORD]");
        assertThat(result.detectionCount()).isEqualTo(2);
        assertThat(result.detectedTypes()).containsExactlyInAnyOrder(
                SecretType.AWS_KEY,
                SecretType.PASSWORD
        );
    }

    @Test
    void shouldHandleCleanNullAndEmptyPromptsSafely() {
        SecretDetectionResult clean = scannerService.scanAndRedact("Explain Spring WebFlux reactive pipelines.");
        assertThat(clean.sanitizedPrompt()).isEqualTo("Explain Spring WebFlux reactive pipelines.");
        assertThat(clean.detectionCount()).isZero();
        assertThat(clean.detectedTypes()).isEmpty();
        assertThat(clean.hasDetections()).isFalse();

        SecretDetectionResult nullResult = scannerService.scanAndRedact(null);
        assertThat(nullResult.sanitizedPrompt()).isEmpty();
        assertThat(nullResult.detectionCount()).isZero();
        assertThat(nullResult.detectedTypes()).isEmpty();

        SecretDetectionResult emptyResult = scannerService.scanAndRedact("");
        assertThat(emptyResult.sanitizedPrompt()).isEmpty();
        assertThat(emptyResult.detectionCount()).isZero();
        assertThat(emptyResult.detectedTypes()).isEmpty();
    }

    @Test
    void shouldScanPromptReactivelyForGatewayFilterIntegration() {
        String prompt = "Email me at security@zenotech.com with PAN ABCDE1234F.";

        StepVerifier.create(scannerService.scanPromptReactive(prompt))
                .assertNext(result -> {
                    assertThat(result.sanitizedPrompt())
                            .isEqualTo("Email me at [REDACTED_EMAIL] with PAN [REDACTED_PAN].");
                    assertThat(result.detectionCount()).isEqualTo(2);
                    assertThat(result.detectedTypes())
                            .containsExactlyInAnyOrder(SecretType.EMAIL, SecretType.PAN);
                })
                .verifyComplete();
    }
}
