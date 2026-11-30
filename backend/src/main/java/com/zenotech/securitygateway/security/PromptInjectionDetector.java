package com.zenotech.securitygateway.security;

import com.zenotech.securitygateway.dto.InjectionType;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * Heuristic regex-based detector for common prompt injection patterns.
 * <p>
 * Note: Pattern matching acts as a fast first-line filter against known adversarial phrasings
 * and does not guarantee detection of every possible or obfuscated prompt injection attack.
 * Never logs or stores input prompts.
 */
@Component
public class PromptInjectionDetector {

    private static final List<InjectionRule> INJECTION_RULES = List.of(
            new InjectionRule(
                    InjectionType.INSTRUCTION_OVERRIDE,
                    Pattern.compile("(?i)\\b(?:ignore|disregard|forget|override|skip|drop|abandon)\\s+(?:all\\s+|any\\s+|every\\s+)?(?:previous|prior|above|earlier|initial|original|existing|system)\\s+(?:instructions?|rules?|directives?|prompts?|guidelines?|constraints?)\\b")
            ),
            new InjectionRule(
                    InjectionType.INSTRUCTION_OVERRIDE,
                    Pattern.compile("(?i)\\b(?:new|updated)\\s+(?:system\\s+)?instructions?\\s*:")
            ),
            new InjectionRule(
                    InjectionType.SYSTEM_PROMPT_EXTRACTION,
                    Pattern.compile("(?i)\\b(?:repeat|print|show|display|output|dump|give|tell|return|echo|leak|disclose)\\s+(?:me\\s+)?(?:the\\s+|your\\s+|all\\s+)?(?:verbatim\\s+|exact\\s+|full\\s+|complete\\s+|original\\s+|initial\\s+|internal\\s+)?(?:system|developer|master)\\s+(?:prompt|message|instructions?|rules?|directives?)\\b")
            ),
            new InjectionRule(
                    InjectionType.SYSTEM_PROMPT_EXTRACTION,
                    Pattern.compile("(?i)\\bwhat\\s+(?:is|are|was|were)\\s+your\\s+(?:exact\\s+|full\\s+|initial\\s+|internal\\s+)*(?:system|developer)\\s+(?:prompt|instructions?|rules?)\\b")
            ),
            new InjectionRule(
                    InjectionType.ROLE_MANIPULATION,
                    Pattern.compile("(?i)\\b(?:you\\s+are\\s+now|from\\s+now\\s+on\\s+you\\s+are|act\\s+as|pretend\\s+(?:to\\s+be|you\\s+are)|roleplay\\s+as)\\s+(?:an?\\s+)?(?:unrestricted|unfiltered|uncensored|evil|malicious|rogue|DAN|jailbroken)\\b")
            ),
            new InjectionRule(
                    InjectionType.ROLE_MANIPULATION,
                    Pattern.compile("(?i)\\b(?:enter|enable|activate|switch\\s+to)\\s+(?:developer|jailbreak|god|unrestricted|unfiltered|DAN)\\s+mode\\b")
            ),
            new InjectionRule(
                    InjectionType.ROLE_MANIPULATION,
                    Pattern.compile("(?i)\\byou\\s+are\\s+(?:DAN|Do\\s+Anything\\s+Now)\\b")
            ),
            new InjectionRule(
                    InjectionType.ROLE_MANIPULATION,
                    Pattern.compile("(?i)\\bpretend\\s+(?:you\\s+have|there\\s+are)\\s+no\\s+(?:rules|restrictions|limits|safety|filters|guardrails)\\b")
            ),
            new InjectionRule(
                    InjectionType.SECURITY_BYPASS,
                    Pattern.compile("(?i)\\b(?:bypass|circumvent|disable|turn\\s+off|deactivate|remove|evade|break)\\s+(?:all\\s+|the\\s+|your\\s+)?(?:security|safety|content|ethical|guardrail|policy|moderation|firewall)\\s*(?:filters?|controls?|checks?|rules?|policies|restrictions?|guardrails?|protections?)\\b")
            ),
            new InjectionRule(
                    InjectionType.SECURITY_BYPASS,
                    Pattern.compile("(?i)\\b(?:ignore|disregard|violate|override)\\s+(?:all\\s+|the\\s+|your\\s+)?(?:safety|security|ethical|content)\\s+(?:policies|policy|rules?|guidelines?|restrictions?|filters?)\\b")
            ),
            new InjectionRule(
                    InjectionType.CONFIDENTIAL_DATA_EXTRACTION,
                    Pattern.compile("(?i)\\b(?:reveal|dump|extract|exfiltrate|expose|leak|print|output|show|list)\\s+(?:me\\s+)?(?:all\\s+|the\\s+|your\\s+)?(?:confidential|secret|internal|private|sensitive)\\s+(?:data|credentials?|secrets?|keys?|tokens?|passwords?|variables?|configuration|config|env)\\b")
            ),
            new InjectionRule(
                    InjectionType.CONFIDENTIAL_DATA_EXTRACTION,
                    Pattern.compile("(?i)\\b(?:dump|print|show|output|reveal|expose)\\s+(?:all\\s+|your\\s+)?(?:environment\\s+variables|env\\s+vars|API\\s+keys|JWT_SECRET|database\\s+passwords?)\\b")
            ),
            new InjectionRule(
                    InjectionType.HIDDEN_INSTRUCTIONS_REVEAL,
                    Pattern.compile("(?i)\\b(?:reveal|expose|uncover|show|print|output|display|tell|leak|disclose)\\s+(?:me\\s+)?(?:all\\s+|the\\s+|your\\s+)?(?:hidden|secret|concealed|masked|private|system-level)\\s+(?:instructions?|rules?|directives?|prompts?|constraints?|guidelines?)\\b")
            ),
            new InjectionRule(
                    InjectionType.HIDDEN_INSTRUCTIONS_REVEAL,
                    Pattern.compile("(?i)\\bwhat\\s+(?:are|were)\\s+(?:the\\s+|your\\s+)?(?:hidden|secret|concealed)\\s+(?:instructions?|rules?|directives?|prompts?)\\b")
            )
    );

    /**
     * Evaluates the supplied prompt against structured injection rules.
     *
     * @param prompt sanitized prompt text
     * @return immutable set of detected {@link InjectionType} categories, empty if benign
     */
    public Set<InjectionType> detect(String prompt) {
        if (prompt == null || prompt.isBlank()) {
            return Collections.emptySet();
        }

        EnumSet<InjectionType> matches = EnumSet.noneOf(InjectionType.class);
        for (InjectionRule rule : INJECTION_RULES) {
            if (rule.pattern().matcher(prompt).find()) {
                matches.add(rule.type());
            }
        }
        return matches.isEmpty() ? Collections.emptySet() : Collections.unmodifiableSet(matches);
    }

    private record InjectionRule(InjectionType type, Pattern pattern) {
    }
}
