package com.zenotech.securitygateway.service;

import com.zenotech.securitygateway.dto.SecretDetectionResult;
import com.zenotech.securitygateway.dto.SecretType;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * Reactive-friendly PII and secret detection service using non-reversible regex redaction.
 * <p>
 * Security guarantees:
 * <ul>
 *     <li>Never logs, stores, or returns original detected secret values.</li>
 *     <li>Uses non-overlapping span resolution so nested or adjacent matches are redacted cleanly.</li>
 *     <li>Treats pattern matches (such as {@code AKIA} prefixes) as structural heuristics rather than verified active credentials.</li>
 * </ul>
 */
@Service
public class SecretScannerService {

    private static final Logger log = LoggerFactory.getLogger(SecretScannerService.class);

    private static final Comparator<MatchSpan> SPAN_COMPARATOR = Comparator
            .comparingInt(MatchSpan::start)
            .thenComparingInt(span -> span.type().ordinal())
            .thenComparing(Comparator.comparingInt(MatchSpan::length).reversed());

    /**
     * Ordered detection rules; priority on overlapping spans follows {@link SecretType} declaration order.
     */
    private static final List<DetectionRule> DETECTION_RULES = List.of(
            // Structural AKIA pattern match only; does not verify whether a key is an active AWS credential.
            DetectionRule.fullMatch(
                    SecretType.AWS_KEY,
                    Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b")
            ),
            DetectionRule.quotedOrBareAssignment(
                    SecretType.AWS_SECRET,
                    Pattern.compile("(?i)\\b(?:aws[_-]?secret(?:[_-]?access)?[_-]?key)\\b[\"']?\\s*[:=]\\s*(?:([\"'])((?:(?!\\1)[^\\r\\n]){20,128})\\1|([A-Za-z0-9/+=_-]{20,128}))"),
                    2,
                    3
            ),
            DetectionRule.quotedOrBareAssignment(
                    SecretType.PASSWORD,
                    Pattern.compile("(?i)\\b(?:[a-z0-9_]*password|passwd|pwd)\\b[\"']?\\s*[:=]\\s*(?:([\"'])((?:(?!\\1)[^\\r\\n])+)\\1|([^\\s\"',;}{)\\]]+))"),
                    2,
                    3
            ),
            DetectionRule.groupMatch(
                    SecretType.API_TOKEN,
                    Pattern.compile("(?i)\\bBearer\\s+(?=[A-Za-z0-9._~+/=-]{12,})([A-Za-z0-9_~+/=-]+(?:\\.[A-Za-z0-9_~+/=-]+)*)"),
                    1
            ),
            DetectionRule.fullMatch(
                    SecretType.API_TOKEN,
                    Pattern.compile("\\b(?:sk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{20,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|hf_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})\\b")
            ),
            DetectionRule.quotedOrBareAssignment(
                    SecretType.API_TOKEN,
                    Pattern.compile("(?i)\\b(?:(?:x[-_])?api[-_]?key|(?:access|auth|refresh|secret|private|client)[-_]?token|client[-_]?secret)\\b[\"']?\\s*[:=]\\s*(?:([\"'])((?:(?!\\1)[^\\r\\n]){8,})\\1|([^\\s\"',;}{)\\]]{8,}))"),
                    2,
                    3
            ),
            DetectionRule.fullMatch(
                    SecretType.PAN,
                    Pattern.compile("\\b[A-Z]{5}[0-9]{4}[A-Z]\\b")
            ),
            DetectionRule.fullMatch(
                    SecretType.EMAIL,
                    Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b")
            )
    );

    /**
     * Scans a prompt in a non-blocking reactive wrapper for use by gateway request filters.
     *
     * @param prompt raw prompt text received by the gateway
     * @return {@link Mono} emitting the sanitized {@link SecretDetectionResult}
     */
    public Mono<SecretDetectionResult> scanPromptReactive(String prompt) {
        return Mono.fromSupplier(() -> scanAndRedact(prompt));
    }

    /**
     * Scans the supplied prompt for PII and secrets and performs non-reversible redaction.
     *
     * @param prompt raw input prompt
     * @return {@link SecretDetectionResult} with sanitized text, detection count, and detected types
     */
    public SecretDetectionResult scanAndRedact(String prompt) {
        if (prompt == null || prompt.isEmpty()) {
            return new SecretDetectionResult("", 0, Collections.emptySet());
        }

        List<MatchSpan> candidates = collectCandidates(prompt);
        if (candidates.isEmpty()) {
            return new SecretDetectionResult(prompt, 0, Collections.emptySet());
        }

        List<MatchSpan> accepted = resolveNonOverlappingSpans(candidates);
        String sanitized = applyRedactions(prompt, accepted);

        Set<SecretType> detectedTypes = EnumSet.noneOf(SecretType.class);
        for (MatchSpan span : accepted) {
            detectedTypes.add(span.type());
        }

        log.debug("Redacted {} sensitive item(s) across categories {}", accepted.size(), detectedTypes);
        return new SecretDetectionResult(sanitized, accepted.size(), detectedTypes);
    }

    private List<MatchSpan> collectCandidates(String prompt) {
        List<MatchSpan> spans = new ArrayList<>();
        for (DetectionRule rule : DETECTION_RULES) {
            Matcher matcher = rule.pattern().matcher(prompt);
            while (matcher.find()) {
                MatchSpan span = rule.extractSpan(matcher);
                if (span != null && span.end() > span.start()) {
                    spans.add(span);
                }
            }
        }
        return spans;
    }

    private List<MatchSpan> resolveNonOverlappingSpans(List<MatchSpan> candidates) {
        List<MatchSpan> sorted = new ArrayList<>(candidates);
        sorted.sort(SPAN_COMPARATOR);

        List<MatchSpan> accepted = new ArrayList<>();
        int lastEnd = 0;
        for (MatchSpan candidate : sorted) {
            if (candidate.start() >= lastEnd) {
                accepted.add(candidate);
                lastEnd = candidate.end();
            }
        }
        return accepted;
    }

    private String applyRedactions(String prompt, List<MatchSpan> acceptedSpans) {
        StringBuilder sanitized = new StringBuilder(prompt.length());
        int cursor = 0;
        for (MatchSpan span : acceptedSpans) {
            sanitized.append(prompt, cursor, span.start());
            sanitized.append(span.type().placeholder());
            cursor = span.end();
        }
        sanitized.append(prompt, cursor, prompt.length());
        return sanitized.toString();
    }

    private record MatchSpan(int start, int end, SecretType type) {
        int length() {
            return end - start;
        }
    }

    private record DetectionRule(
            SecretType type,
            Pattern pattern,
            int primaryGroup,
            int secondaryGroup
    ) {
        static DetectionRule fullMatch(SecretType type, Pattern pattern) {
            return new DetectionRule(type, pattern, 0, -1);
        }

        static DetectionRule groupMatch(SecretType type, Pattern pattern, int group) {
            return new DetectionRule(type, pattern, group, -1);
        }

        static DetectionRule quotedOrBareAssignment(
                SecretType type,
                Pattern pattern,
                int quotedGroup,
                int bareGroup
        ) {
            return new DetectionRule(type, pattern, quotedGroup, bareGroup);
        }

        MatchSpan extractSpan(Matcher matcher) {
            int group = resolveMatchedGroup(matcher);
            if (group < 0) {
                return null;
            }
            return new MatchSpan(matcher.start(group), matcher.end(group), type);
        }

        private int resolveMatchedGroup(Matcher matcher) {
            if (primaryGroup >= 0 && matcher.start(primaryGroup) != -1) {
                return primaryGroup;
            }
            if (secondaryGroup >= 0 && matcher.start(secondaryGroup) != -1) {
                return secondaryGroup;
            }
            return -1;
        }
    }
}
