package com.loginapp.idp.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.loginapp.crypto.AKPKey;
import com.loginapp.crypto.MLDSASigner;
import com.loginapp.idp.config.KeyVaultService;
import com.loginapp.idp.model.Session;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final SecureRandom RNG = new SecureRandom();
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    public record UserRecord(String userId, String password, List<String> roles, List<String> permissions) {}

    public record LoginResult(
            String accessToken,
            String sessionId,
            String refreshToken,
            long expiresIn,
            String kid,
            String alg,
            Session session
    ) {}

    private static final Map<String, UserRecord> USERS = Map.of(
            "alice", new UserRecord("user-12345", "password", List.of("user"), List.of("read:orders", "write:orders")),
            "admin", new UserRecord("user-99999", "admin", List.of("user", "admin"), List.of("read:orders", "write:orders", "admin:orders"))
    );

    private final KeyVaultService keyVault;
    private final StringRedisTemplate redis;
    private final ObjectMapper mapper;
    private final String issuer;
    private final String audience;
    private final long accessTokenTtlSeconds;
    private final long sessionTtlSeconds;

    // In-memory backup of active refresh hashes & revoked hashes for local rebuild/revocation
    private final Map<String, Session> sessionBackupDb = new ConcurrentHashMap<>();
    private final Set<String> revokedRefreshHashes = ConcurrentHashMap.newKeySet();

    public AuthService(
            KeyVaultService keyVault,
            StringRedisTemplate redis,
            ObjectMapper mapper,
            @Value("${loginapp.issuer:loginapp}") String issuer,
            @Value("${loginapp.audience:api}") String audience,
            @Value("${loginapp.access-token-ttl-seconds:900}") long accessTokenTtlSeconds,
            @Value("${loginapp.session-ttl-seconds:28800}") long sessionTtlSeconds) {
        this.keyVault = keyVault;
        this.redis = redis;
        this.mapper = mapper;
        this.issuer = issuer;
        this.audience = audience;
        this.accessTokenTtlSeconds = accessTokenTtlSeconds;
        this.sessionTtlSeconds = sessionTtlSeconds;
    }

    public LoginResult login(String username, String password, String clientType, String requestedAlg) throws Exception {
        UserRecord user = USERS.get(username);
        if (user == null || !user.password().equals(password)) {
            throw new SecurityException("Invalid credentials");
        }

        String sessionId = "sess-" + randomUrlSafe(12);
        String refreshToken = randomUrlSafe(32); // opaque 32B
        String refreshHash = sha256Hex(refreshToken);

        String alg = "PS256".equalsIgnoreCase(requestedAlg) ? "PS256" : "ML-DSA-65";
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(accessTokenTtlSeconds);

        SignedToken signed = signAccessToken(user, sessionId, now, exp, alg);

        Session session = new Session(
                sessionId,
                user.userId(),
                user.roles(),
                user.permissions(),
                signed.token(),
                exp.getEpochSecond(),
                refreshHash,
                now.getEpochSecond(),
                now.getEpochSecond(),
                clientType != null ? clientType : "web"
        );

        persistSession(session);
        log.info("Issued {} JWT sub={} sid={} kid={} tokenBytes={}",
                alg, user.userId(), sessionId, signed.kid(), signed.token().length());

        return new LoginResult(signed.token(), sessionId, refreshToken, accessTokenTtlSeconds, signed.kid(), alg, session);
    }

    public LoginResult refresh(String sessionId, String refreshToken) throws Exception {
        if (sessionId == null || refreshToken == null) {
            throw new SecurityException("Missing sessionId or refreshToken");
        }
        String incomingHash = sha256Hex(refreshToken);
        if (revokedRefreshHashes.contains(incomingHash)) {
            throw new SecurityException("Refresh token revoked");
        }

        Session existing = loadSession(sessionId);
        if (existing == null || !incomingHash.equals(existing.refreshTokenHash())) {
            throw new SecurityException("Invalid session or refresh token");
        }

        // Rotate refresh token (LLD Flow 3 & Section 9)
        revokedRefreshHashes.add(incomingHash);
        String newRefreshToken = randomUrlSafe(32);
        String newRefreshHash = sha256Hex(newRefreshToken);

        Instant now = Instant.now();
        Instant exp = now.plusSeconds(accessTokenTtlSeconds);
        UserRecord user = new UserRecord(existing.userId(), "", existing.roles(), existing.permissions());
        SignedToken signed = signAccessToken(user, sessionId, now, exp, "ML-DSA-65");

        Session updated = new Session(
                existing.sessionId(),
                existing.userId(),
                existing.roles(),
                existing.permissions(),
                signed.token(),
                exp.getEpochSecond(),
                newRefreshHash,
                existing.createdAt(),
                now.getEpochSecond(),
                existing.clientType()
        );

        persistSession(updated);
        log.info("Refreshed session sub={} sid={} kid={}", updated.userId(), sessionId, signed.kid());

        return new LoginResult(signed.token(), sessionId, newRefreshToken, accessTokenTtlSeconds, signed.kid(), "ML-DSA-65", updated);
    }

    public Session validateRefreshForRebuild(String sessionId, String refreshToken) {
        if (sessionId == null) return null;
        Session existing = sessionBackupDb.get(sessionId);
        if (existing == null) return null;
        if (refreshToken != null) {
            String hash = sha256Hex(refreshToken);
            if (revokedRefreshHashes.contains(hash) || !hash.equals(existing.refreshTokenHash())) {
                return null;
            }
        }
        long now = Instant.now().getEpochSecond();
        if (now - existing.createdAt() > sessionTtlSeconds) {
            return null;
        }
        return existing;
    }

    public void logout(String sessionId, String refreshToken) {
        if (refreshToken != null && !refreshToken.isBlank()) {
            revokedRefreshHashes.add(sha256Hex(refreshToken));
        }
        if (sessionId != null && !sessionId.isBlank()) {
            Session removed = sessionBackupDb.remove(sessionId);
            if (removed != null && removed.refreshTokenHash() != null) {
                revokedRefreshHashes.add(removed.refreshTokenHash());
            }
            redis.delete("session:" + sessionId);
            // LLD Flow 5: Publish invalidation event so all BFF replicas evict Caffeine immediately
            redis.convertAndSend("session:invalidate:" + sessionId, sessionId);
            log.info("Logged out and published invalidation for sid={}", sessionId);
        }
    }

    private record SignedToken(String token, String kid) {}

    private SignedToken signAccessToken(UserRecord user, String sessionId, Instant now, Instant exp, String alg) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(user.userId())
                .audience(audience)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .claim("sid", sessionId)
                .claim("roles", user.roles())
                .build();

        if ("PS256".equals(alg)) {
            RSAKey rsa = keyVault.getMigrationRsaKey();
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.PS256)
                    .keyID(rsa.getKeyID())
                    .type(JOSEObjectType.JWT)
                    .build();
            SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(new RSASSASigner(rsa));
            return new SignedToken(jwt.serialize(), rsa.getKeyID());
        }

        AKPKey akp = keyVault.getActiveAkpKey();
        JWSHeader header = new JWSHeader.Builder(AKPKey.ML_DSA_65)
                .keyID(akp.getKeyID())
                .type(JOSEObjectType.JWT)
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(new MLDSASigner(akp));
        return new SignedToken(jwt.serialize(), akp.getKeyID());
    }

    private void persistSession(Session session) throws Exception {
        String json = mapper.writeValueAsString(session);
        redis.opsForValue().set("session:" + session.sessionId(), json, Duration.ofSeconds(sessionTtlSeconds));
        sessionBackupDb.put(session.sessionId(), session);
    }

    private Session loadSession(String sessionId) throws Exception {
        String json = redis.opsForValue().get("session:" + sessionId);
        if (json != null) {
            return mapper.readValue(json, Session.class);
        }
        return sessionBackupDb.get(sessionId);
    }

    private static String randomUrlSafe(int numBytes) {
        byte[] bytes = new byte[numBytes];
        RNG.nextBytes(bytes);
        return B64URL.encodeToString(bytes);
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
