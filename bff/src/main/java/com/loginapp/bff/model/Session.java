package com.loginapp.bff.model;

import java.time.Instant;
import java.util.List;

public record Session(
        String sessionId,
        String userId,
        List<String> roles,
        List<String> permissions,
        String accessToken,
        long accessTokenExp,
        String refreshTokenHash,
        long createdAt,
        long lastAccessedAt,
        String clientType
) {
    public boolean isSessionExpired(long sessionTtlSeconds) {
        return Instant.now().getEpochSecond() > (createdAt + sessionTtlSeconds);
    }

    public boolean isAccessTokenNearExpiry(long accessTokenTtlSeconds) {
        long remaining = accessTokenExp - Instant.now().getEpochSecond();
        return remaining < (accessTokenTtlSeconds * 20 / 100);
    }
}
