package com.loginapp.extauthz.service;

import com.loginapp.crypto.MixedJwks;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Fetches and caches LoginApp's mixed JWKS (RFC 9964 AKP ML-DSA-65 + migration RSA PS256)
 * for 5 minutes, with on-demand refresh on unknown kid (key rotation).
 */
@Service
public class JwksService {

    private static final Logger log = LoggerFactory.getLogger(JwksService.class);

    private final RestClient loginAppClient;
    private final long cacheSeconds;

    private record CachedJwks(MixedJwks jwks, Instant fetchedAt) {}
    private final AtomicReference<CachedJwks> cache = new AtomicReference<>();

    public JwksService(
            @Value("${extauthz.loginapp-url:http://loginapp:8081}") String loginAppUrl,
            @Value("${extauthz.jwks-cache-seconds:300}") long cacheSeconds) {
        this.loginAppClient = loginAppUrl != null ? RestClient.builder().baseUrl(loginAppUrl).build() : null;
        this.cacheSeconds = cacheSeconds;
    }

    @jakarta.annotation.PostConstruct
    public void warmUp() {
        if (loginAppClient == null) return;
        try {
            refresh();
        } catch (Exception e) {
            log.warn("Initial JWKS warm-up deferred: {}", e.getMessage());
        }
    }

    public MixedJwks getCached() {
        CachedJwks current = cache.get();
        if (current != null && Instant.now().isBefore(current.fetchedAt().plusSeconds(cacheSeconds))) {
            return current.jwks();
        }
        return refresh();
    }

    public synchronized MixedJwks refresh() {
        String json = loginAppClient.get()
                .uri("/.well-known/jwks.json")
                .retrieve()
                .body(String.class);
        MixedJwks parsed = MixedJwks.parse(json);
        cache.set(new CachedJwks(parsed, Instant.now()));
        log.info("Refreshed JWKS cache from LoginApp ({} keys)", parsed.size());
        return parsed;
    }
}
