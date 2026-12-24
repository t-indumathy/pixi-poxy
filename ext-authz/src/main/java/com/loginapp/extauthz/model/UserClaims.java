package com.loginapp.extauthz.model;

import java.util.List;

public record UserClaims(
        String userId,
        List<String> roles,
        String sessionId,
        String kid,
        String alg
) {
    public String rolesHeader() {
        return roles == null ? "" : String.join(",", roles);
    }
}
