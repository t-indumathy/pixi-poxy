package com.loginapp.bff.client;

import com.loginapp.bff.model.Session;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.util.Map;

@Component
public class LoginAppClient {

    private final RestClient client;

    public LoginAppClient(@Value("${bff.loginapp-url:http://loginapp:8081}") String loginAppUrl) {
        this.client = RestClient.builder().baseUrl(loginAppUrl).build();
    }

    public record LoginResponse(
            String accessToken,
            String sessionId,
            String refreshToken,
            long expiresIn,
            String kid,
            String alg,
            Session session
    ) {}

    public LoginResponse login(String username, String password, String alg) {
        return client.post()
                .uri("/login")
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of(
                        "username", username,
                        "password", password,
                        "clientType", "web",
                        "alg", alg != null ? alg : "ML-DSA-65"
                ))
                .retrieve()
                .body(LoginResponse.class);
    }

    public LoginResponse refresh(String sessionId, String refreshToken) {
        return client.post()
                .uri("/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("sessionId", sessionId, "refreshToken", refreshToken))
                .retrieve()
                .body(LoginResponse.class);
    }

    public Session validateRefresh(String sessionId, String refreshToken) {
        try {
            Map<String, String> body = refreshToken != null
                    ? Map.of("sessionId", sessionId, "refreshToken", refreshToken)
                    : Map.of("sessionId", sessionId);
            return client.post()
                    .uri("/validate-refresh")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(body)
                    .retrieve()
                    .body(Session.class);
        } catch (Exception e) {
            return null;
        }
    }

    public void logout(String sessionId, String refreshToken) {
        client.post()
                .uri("/logout")
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of(
                        "sessionId", sessionId != null ? sessionId : "",
                        "refreshToken", refreshToken != null ? refreshToken : ""
                ))
                .retrieve()
                .toBodilessEntity();
    }

    public String fetchJwksJson() {
        return client.get()
                .uri("/.well-known/jwks.json")
                .retrieve()
                .body(String.class);
    }
}
