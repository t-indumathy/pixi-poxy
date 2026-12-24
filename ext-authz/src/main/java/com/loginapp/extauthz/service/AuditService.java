package com.loginapp.extauthz.service;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * In-memory ring buffer of recent ext-authz Nimbus JWS verification decisions
 * (never stores raw tokens — only metadata, reason, verifier, and duration in us).
 */
@Service
public class AuditService {

    public record DecisionEvent(
            String timestamp,
            String outcome,
            String reason,
            String alg,
            String kid,
            String sub,
            String verifier,
            long verifyMicros,
            int tokenBytes,
            String path
    ) {}

    private static final int MAX_EVENTS = 25;
    private final Deque<DecisionEvent> events = new ConcurrentLinkedDeque<>();

    public void record(
            String outcome,
            String reason,
            String alg,
            String kid,
            String sub,
            String verifier,
            long verifyMicros,
            int tokenBytes,
            String path) {
        events.addFirst(new DecisionEvent(
                Instant.now().toString(),
                outcome,
                reason,
                alg != null ? alg : "-",
                kid != null ? kid : "-",
                sub != null ? sub : "-",
                verifier != null ? verifier : "Nimbus",
                verifyMicros,
                tokenBytes,
                path != null ? path : "-"
        ));
        while (events.size() > MAX_EVENTS) {
            events.pollLast();
        }
    }

    public List<DecisionEvent> recent() {
        return new ArrayList<>(events);
    }

    public void clear() {
        events.clear();
    }
}
