package com.loginapp.bff.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.benmanes.caffeine.cache.Cache;
import com.loginapp.bff.client.LoginAppClient;
import com.loginapp.bff.model.Session;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * LLD Section 7.2: Caffeine local cache (0.01ms) -> Redis (0.5-1ms) -> LoginApp rebuild (rare).
 */
@Service
public class SessionService {

    private static final Logger log = LoggerFactory.getLogger(SessionService.class);

    private final Cache<String, Session> localCache;
    private final StringRedisTemplate redis;
    private final LoginAppClient loginAppClient;
    private final ObjectMapper mapper;
    private final long sessionTtlSeconds;

    private final Counter localHitCounter;
    private final Counter redisHitCounter;
    private final Counter missCounter;
    private final Timer lookupTimer;

    public SessionService(
            Cache<String, Session> localCache,
            StringRedisTemplate redis,
            LoginAppClient loginAppClient,
            ObjectMapper mapper,
            MeterRegistry meterRegistry,
            @Value("${bff.session-ttl-seconds:28800}") long sessionTtlSeconds) {
        this.localCache = localCache;
        this.redis = redis;
        this.loginAppClient = loginAppClient;
        this.mapper = mapper;
        this.sessionTtlSeconds = sessionTtlSeconds;

        this.localHitCounter = Counter.builder("bff_session_lookup_total")
                .tag("result", "local_hit").register(meterRegistry);
        this.redisHitCounter = Counter.builder("bff_session_lookup_total")
                .tag("result", "redis_hit").register(meterRegistry);
        this.missCounter = Counter.builder("bff_session_lookup_total")
                .tag("result", "miss").register(meterRegistry);
        this.lookupTimer = Timer.builder("bff_session_lookup_duration_ms")
                .register(meterRegistry);
    }

    public Session getSession(String sessionId, String refreshTokenCookie) {
        if (sessionId == null || sessionId.isBlank()) {
            missCounter.increment();
            return null;
        }
        long startNanos = System.nanoTime();
        try {
            // 1. Caffeine local cache (hot path: ~0.01ms)
            Session local = localCache.getIfPresent(sessionId);
            if (local != null) {
                if (local.isSessionExpired(sessionTtlSeconds)) {
                    localCache.invalidate(sessionId);
                } else {
                    localHitCounter.increment();
                    return local;
                }
            }

            // 2. Redis lookup (~0.5-1ms)
            String json = redis.opsForValue().get("session:" + sessionId);
            if (json != null) {
                Session fromRedis = mapper.readValue(json, Session.class);
                if (!fromRedis.isSessionExpired(sessionTtlSeconds)) {
                    localCache.put(sessionId, fromRedis);
                    redisHitCounter.increment();
                    return fromRedis;
                }
            }

            // 3. Rare rebuild via LoginApp if refresh_token cookie is present
            missCounter.increment();
            if (refreshTokenCookie != null && !refreshTokenCookie.isBlank()) {
                Session rebuilt = loginAppClient.validateRefresh(sessionId, refreshTokenCookie);
                if (rebuilt != null && !rebuilt.isSessionExpired(sessionTtlSeconds)) {
                    redis.opsForValue().set(
                            "session:" + sessionId,
                            mapper.writeValueAsString(rebuilt),
                            Duration.ofSeconds(sessionTtlSeconds));
                    localCache.put(sessionId, rebuilt);
                    return rebuilt;
                }
            }
            return null;
        } catch (Exception e) {
            log.warn("Session lookup error for sid={}: {}", sessionId, e.getMessage());
            return null;
        } finally {
            lookupTimer.record(System.nanoTime() - startNanos, TimeUnit.NANOSECONDS);
        }
    }

    public void putLocal(Session session) {
        if (session != null && session.sessionId() != null) {
            localCache.put(session.sessionId(), session);
        }
    }

    public void evictLocal(String sessionId) {
        if (sessionId != null) {
            localCache.invalidate(sessionId);
        }
    }
}
