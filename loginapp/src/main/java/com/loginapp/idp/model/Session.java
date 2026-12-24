package com.loginapp.idp.model;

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
}
