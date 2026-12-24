package com.loginapp.idp.controller;

import com.loginapp.crypto.AKPKey;
import com.loginapp.idp.config.KeyVaultService;
import com.loginapp.idp.model.Session;
import com.loginapp.idp.service.AuthService;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Duration;
import java.util.Map;

@RestController
public class AuthController {

    private final AuthService authService;
    private final KeyVaultService keyVault;

    public AuthController(AuthService authService, KeyVaultService keyVault) {
        this.authService = authService;
        this.keyVault = keyVault;
    }

    public record LoginRequest(String username, String password, String clientType, String alg) {}
    public record RefreshRequest(String sessionId, String refreshToken) {}
    public record LogoutRequest(String sessionId, String refreshToken) {}
    public record RotateRequest(String kid) {}

    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofSeconds(300)))
                .body(keyVault.buildPublicJwks());
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest req) {
        try {
            AuthService.LoginResult res = authService.login(req.username(), req.password(), req.clientType(), req.alg());
            return ResponseEntity.ok(Map.of(
                    "accessToken", res.accessToken(),
                    "sessionId", res.sessionId(),
                    "refreshToken", res.refreshToken(),
                    "expiresIn", res.expiresIn(),
                    "kid", res.kid(),
                    "alg", res.alg(),
                    "session", res.session()
            ));
        } catch (SecurityException e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Login failed"));
        }
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody RefreshRequest req) {
        try {
            AuthService.LoginResult res = authService.refresh(req.sessionId(), req.refreshToken());
            return ResponseEntity.ok(Map.of(
                    "accessToken", res.accessToken(),
                    "sessionId", res.sessionId(),
                    "refreshToken", res.refreshToken(),
                    "expiresIn", res.expiresIn(),
                    "kid", res.kid(),
                    "session", res.session()
            ));
        } catch (SecurityException e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Refresh failed"));
        }
    }

    @PostMapping("/validate-refresh")
    public ResponseEntity<?> validateRefresh(@RequestBody RefreshRequest req) {
        Session rebuilt = authService.validateRefreshForRebuild(req.sessionId(), req.refreshToken());
        if (rebuilt == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Session invalid"));
        }
        return ResponseEntity.ok(rebuilt);
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestBody LogoutRequest req) {
        authService.logout(req.sessionId(), req.refreshToken());
        return ResponseEntity.ok(Map.of("status", "logged_out"));
    }

    @PostMapping("/admin/rotate-key")
    public ResponseEntity<?> rotateKey(@RequestBody(required = false) RotateRequest req) {
        AKPKey next = keyVault.rotateMlDsaKey(req != null ? req.kid() : null);
        return ResponseEntity.ok(Map.of("activeKid", next.getKeyID(), "alg", next.getAlgorithm().getName()));
    }
}
