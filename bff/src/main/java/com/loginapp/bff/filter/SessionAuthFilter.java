package com.loginapp.bff.filter;

import com.loginapp.bff.model.Session;
import com.loginapp.bff.service.SessionService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

/**
 * LLD Flow 2: Hot-path web API filter for /api/web/*.
 * Extracts session_id cookie -> Caffeine/Redis lookup -> skips ML-DSA re-verify ->
 * attaches verified Session and request-id for forwarding to API over mTLS.
 */
@Component
public class SessionAuthFilter extends OncePerRequestFilter {

    public static final String ATTR_SESSION = "bff.session";
    public static final String ATTR_REQUEST_ID = "bff.requestId";

    private final SessionService sessionService;
    private final long accessTokenTtlSeconds;

    public SessionAuthFilter(
            SessionService sessionService,
            @Value("${bff.access-token-ttl-seconds:900}") long accessTokenTtlSeconds) {
        this.sessionService = sessionService;
        this.accessTokenTtlSeconds = accessTokenTtlSeconds;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/api/web/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String sessionId = readCookie(request, "session_id");
        String refreshToken = readCookie(request, "refresh_token");

        Session session = sessionService.getSession(sessionId, refreshToken);
        if (session == null) {
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"Unauthorized: missing or expired session\"}");
            return;
        }

        // LLD Flow 3: Proactively hint silent refresh when < 20% access token TTL remains
        if (session.isAccessTokenNearExpiry(accessTokenTtlSeconds)) {
            response.setHeader("X-Token-Refresh-Recommended", "true");
        }

        String requestId = request.getHeader("x-request-id");
        if (requestId == null || requestId.isBlank()) {
            requestId = UUID.randomUUID().toString();
        }

        request.setAttribute(ATTR_SESSION, session);
        request.setAttribute(ATTR_REQUEST_ID, requestId);
        filterChain.doFilter(request, response);
    }

    public static String readCookie(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) return null;
        for (Cookie c : cookies) {
            if (name.equals(c.getName())) {
                return c.getValue();
            }
        }
        return null;
    }
}
