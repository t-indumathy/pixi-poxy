package com.loginapp.bff.controller;

import com.loginapp.bff.client.LoginAppClient;
import com.loginapp.bff.filter.SessionAuthFilter;
import com.loginapp.bff.model.Session;
import com.loginapp.bff.service.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

import java.time.Duration;
import java.util.Map;

/**
 * Option B BFF: Pure browser cookie/session handler.
 * - Never exposes the ~5KB ML-DSA-65 JWT to browser JS or cookies.
 * - Looks up Session in Caffeine (in-memory) -> Redis (fallback on miss).
 * - Swaps the tiny session_id cookie for Authorization: Bearer <ML-DSA-65 JWT>
 *   when calling api-service, where Istio invokes dedicated ext-authz (Nimbus) to verify JWS.
 */
@RestController
public class WebAuthController {

    private final LoginAppClient loginAppClient;
    private final SessionService sessionService;
    private final RestClient apiClient;
    private final boolean cookieSecure;
    private final long sessionTtlSeconds;

    public WebAuthController(
            LoginAppClient loginAppClient,
            SessionService sessionService,
            @Value("${bff.api-service-url:http://api-service:8082}") String apiServiceUrl,
            @Value("${bff.cookie-secure:false}") boolean cookieSecure,
            @Value("${bff.session-ttl-seconds:28800}") long sessionTtlSeconds) {
        this.loginAppClient = loginAppClient;
        this.sessionService = sessionService;
        this.apiClient = RestClient.builder().baseUrl(apiServiceUrl).build();
        this.cookieSecure = cookieSecure;
        this.sessionTtlSeconds = sessionTtlSeconds;
    }

    public record WebLoginRequest(String username, String password, String alg) {}

    @PostMapping("/web/login")
    public ResponseEntity<?> webLogin(@RequestBody WebLoginRequest req) {
        try {
            LoginAppClient.LoginResponse res = loginAppClient.login(req.username(), req.password(), req.alg());
            sessionService.putLocal(res.session());

            ResponseCookie refreshCookie = buildCookie("refresh_token", res.refreshToken(), sessionTtlSeconds);
            ResponseCookie sessionCookie = buildCookie("session_id", res.sessionId(), sessionTtlSeconds);

            // Option B: Keep the ~5KB ML-DSA JWT server-side (Caffeine + Redis); never return it to browser JS
            return ResponseEntity.ok()
                    .header(HttpHeaders.SET_COOKIE, refreshCookie.toString())
                    .header(HttpHeaders.SET_COOKIE, sessionCookie.toString())
                    .body(Map.of(
                            "authenticated", true,
                            "userId", res.session().userId(),
                            "expiresIn", res.expiresIn(),
                            "kid", res.kid(),
                            "alg", res.alg(),
                            "serverSideTokenBytes", res.accessToken().length()
                    ));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Authentication failed"));
        }
    }

    @PostMapping("/web/refresh")
    public ResponseEntity<?> webRefresh(HttpServletRequest request) {
        String sessionId = SessionAuthFilter.readCookie(request, "session_id");
        String refreshToken = SessionAuthFilter.readCookie(request, "refresh_token");
        if (sessionId == null || refreshToken == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Missing session cookies"));
        }
        try {
            LoginAppClient.LoginResponse res = loginAppClient.refresh(sessionId, refreshToken);
            sessionService.putLocal(res.session());

            ResponseCookie rotatedRefresh = buildCookie("refresh_token", res.refreshToken(), sessionTtlSeconds);
            return ResponseEntity.ok()
                    .header(HttpHeaders.SET_COOKIE, rotatedRefresh.toString())
                    .body(Map.of(
                            "authenticated", true,
                            "userId", res.session().userId(),
                            "expiresIn", res.expiresIn(),
                            "kid", res.kid(),
                            "serverSideTokenBytes", res.accessToken().length()
                    ));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Refresh failed"));
        }
    }

    @PostMapping("/web/logout")
    public ResponseEntity<?> webLogout(HttpServletRequest request) {
        String sessionId = SessionAuthFilter.readCookie(request, "session_id");
        String refreshToken = SessionAuthFilter.readCookie(request, "refresh_token");

        if (sessionId != null || refreshToken != null) {
            try {
                loginAppClient.logout(sessionId, refreshToken);
            } catch (Exception ignored) {
            }
            sessionService.evictLocal(sessionId);
        }

        ResponseCookie clearRefresh = buildCookie("refresh_token", "", 0);
        ResponseCookie clearSession = buildCookie("session_id", "", 0);

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, clearRefresh.toString())
                .header(HttpHeaders.SET_COOKIE, clearSession.toString())
                .body(Map.of("status", "logged_out"));
    }

    /**
     * Option B Web API Proxy:
     * Swaps the browser's tiny session_id cookie for Authorization: Bearer <ML-DSA-65 JWT>
     * (from Caffeine in-memory cache or Redis fallback) and forwards to api-service.
     * Istio intercepts the call at api-service and invokes ext-authz (Nimbus) to verify the JWS,
     * strip Authorization, and inject x-user-id / x-roles.
     */
    @RequestMapping("/api/web/**")
    public ResponseEntity<String> proxyWebApi(
            HttpServletRequest request,
            @RequestBody(required = false) String body) {

        Session session = (Session) request.getAttribute(SessionAuthFilter.ATTR_SESSION);
        String requestId = (String) request.getAttribute(SessionAuthFilter.ATTR_REQUEST_ID);

        String downstreamPath = request.getRequestURI().substring("/api/web".length());
        if (request.getQueryString() != null) {
            downstreamPath += "?" + request.getQueryString();
        }

        HttpMethod method = HttpMethod.valueOf(request.getMethod());
        RestClient.RequestBodySpec spec = apiClient.method(method)
                .uri(downstreamPath)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken())
                .header("x-request-id", requestId);

        if (body != null && !body.isEmpty()) {
            spec = spec.contentType(MediaType.APPLICATION_JSON).body(body);
        }

        try {
            ResponseEntity<String> downstream = spec.retrieve().toEntity(String.class);
            return ResponseEntity.status(downstream.getStatusCode())
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(downstream.getBody());
        } catch (HttpClientErrorException e) {
            return ResponseEntity.status(e.getStatusCode())
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(e.getResponseBodyAsString());
        }
    }

    private ResponseCookie buildCookie(String name, String value, long maxAgeSeconds) {
        return ResponseCookie.from(name, value)
                .path("/")
                .httpOnly(true)
                .secure(cookieSecure)
                .sameSite("Lax")
                .maxAge(Duration.ofSeconds(maxAgeSeconds))
                .build();
    }
}
