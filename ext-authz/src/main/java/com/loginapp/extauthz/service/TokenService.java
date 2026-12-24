package com.loginapp.extauthz.service;

import com.loginapp.crypto.AKPKey;
import com.loginapp.crypto.MLDSAVerifier;
import com.loginapp.crypto.MixedJwks;
import com.loginapp.extauthz.model.UserClaims;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Single JWS verification engine for BOTH web (from BFF) and mobile (from Istio Gateway).
 * Enforces ML-DSA-65 / PS256 allow-list, kid binding, AKP/RSA confusion checks, and RFC 9964 rules.
 */
@Service
public class TokenService {

    private static final Logger log = LoggerFactory.getLogger(TokenService.class);
    private static final String EXPECTED_ISSUER = "loginapp";
    private static final long MAX_LIFETIME_SECONDS = 8 * 3600;
    private static final long CLOCK_SKEW_MILLIS = 30_000;

    public record VerificationOutcome(
            boolean valid,
            String reason,
            UserClaims claims,
            String alg,
            String kid,
            String verifier,
            long verifyMicros,
            int tokenBytes
    ) {}

    private final JwksService jwksService;
    private final Timer verifyTimer;

    public TokenService(JwksService jwksService, MeterRegistry meterRegistry) {
        this.jwksService = jwksService;
        this.verifyTimer = Timer.builder("ext_authz_mldsa_verify_duration_us")
                .description("ML-DSA / PS256 JWT verification duration in ext-authz")
                .register(meterRegistry);
    }

    public Optional<UserClaims> verifyAndExtract(String token) {
        VerificationOutcome out = verifyDetailed(token, jwksService.getCached(), true);
        return out.valid() ? Optional.of(out.claims()) : Optional.empty();
    }

    public Optional<UserClaims> verifyAndExtract(String token, MixedJwks jwkSet, boolean allowRefresh) {
        VerificationOutcome out = verifyDetailed(token, jwkSet, allowRefresh);
        return out.valid() ? Optional.of(out.claims()) : Optional.empty();
    }

    public VerificationOutcome verifyDetailed(String token) {
        return verifyDetailed(token, jwksService.getCached(), true);
    }

    public VerificationOutcome verifyDetailed(String token, MixedJwks jwkSet, boolean allowRefresh) {
        if (token == null || token.isBlank()) {
            return new VerificationOutcome(false, "EMPTY_TOKEN", null, null, null, "Nimbus", 0, 0);
        }
        int tokenBytes = token.length();
        long startNanos = System.nanoTime();
        String algName = null;
        String kid = null;
        String verifierName = "Nimbus";
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            kid = jwt.getHeader().getKeyID();
            JWSAlgorithm alg = jwt.getHeader().getAlgorithm();
            algName = alg != null ? alg.getName() : "none";

            if (!AKPKey.ML_DSA_65.equals(alg) && !JWSAlgorithm.PS256.equals(alg)) {
                log.warn("Rejected JWT with disallowed alg={} kid={}", alg, kid);
                return fail("ALG_NOT_ALLOWED", algName, kid, "Nimbus allow-list", startNanos, tokenBytes);
            }

            if (kid == null || kid.isBlank()) {
                return fail("MISSING_KID", algName, kid, "Nimbus header check", startNanos, tokenBytes);
            }

            Object jwk = jwkSet.findKeyById(kid);
            if (jwk == null && allowRefresh) {
                jwk = jwksService.refresh().findKeyById(kid);
            }
            if (jwk == null) {
                log.warn("Unknown kid={} rejected", kid);
                return fail("UNKNOWN_KID", algName, kid, "Nimbus JWKS lookup", startNanos, tokenBytes);
            }

            JWSVerifier verifier;
            if (jwk instanceof AKPKey akp) {
                verifierName = "Nimbus MLDSAVerifier (JDK 25 JCA)";
                if (!alg.equals(akp.getAlgorithm())) {
                    log.warn("Alg mismatch for AKP kid={}: token={} key={}", kid, alg, akp.getAlgorithm());
                    return fail("AKP_ALG_MISMATCH", algName, kid, verifierName, startNanos, tokenBytes);
                }
                verifier = new MLDSAVerifier(akp);
            } else if (jwk instanceof RSAKey rsa) {
                verifierName = "Nimbus RSASSAVerifier";
                if (!JWSAlgorithm.PS256.equals(alg)) {
                    log.warn("Alg mismatch for RSA kid={}: token={}", kid, alg);
                    return fail("RSA_ALG_MISMATCH", algName, kid, verifierName, startNanos, tokenBytes);
                }
                if (rsa.getAlgorithm() != null && !alg.equals(rsa.getAlgorithm())) {
                    return fail("RSA_KEY_ALG_MISMATCH", algName, kid, verifierName, startNanos, tokenBytes);
                }
                verifier = new RSASSAVerifier(rsa);
            } else {
                return fail("UNSUPPORTED_JWK", algName, kid, verifierName, startNanos, tokenBytes);
            }

            if (!jwt.verify(verifier)) {
                log.warn("Signature verification failed for kid={} alg={}", kid, alg);
                return fail("SIGNATURE_VERIFICATION_FAILED", algName, kid, verifierName, startNanos, tokenBytes);
            }

            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            if (!EXPECTED_ISSUER.equals(claims.getIssuer())) {
                return fail("INVALID_ISSUER", algName, kid, verifierName, startNanos, tokenBytes);
            }

            long nowMs = System.currentTimeMillis();
            Date exp = claims.getExpirationTime();
            Date iat = claims.getIssueTime();
            if (exp == null || exp.getTime() <= nowMs) {
                return fail("TOKEN_EXPIRED", algName, kid, verifierName, startNanos, tokenBytes);
            }
            if (iat != null && iat.getTime() > nowMs + CLOCK_SKEW_MILLIS) {
                return fail("IAT_IN_FUTURE", algName, kid, verifierName, startNanos, tokenBytes);
            }
            if (iat != null) {
                long lifetimeSeconds = (exp.getTime() - iat.getTime()) / 1000;
                if (lifetimeSeconds > MAX_LIFETIME_SECONDS || lifetimeSeconds <= 0) {
                    return fail("LIFETIME_EXCEEDS_8H", algName, kid, verifierName, startNanos, tokenBytes);
                }
            }

            List<String> roles = claims.getStringListClaim("roles");
            String sid = claims.getStringClaim("sid");
            long elapsedUs = (System.nanoTime() - startNanos) / 1_000;
            UserClaims userClaims = new UserClaims(
                    claims.getSubject(),
                    roles != null ? roles : List.of(),
                    sid,
                    kid,
                    alg.getName()
            );
            return new VerificationOutcome(true, "VALID_SIGNATURE", userClaims, algName, kid, verifierName, elapsedUs, tokenBytes);
        } catch (Exception e) {
            log.debug("JWT verification error: {}", e.getMessage());
            return fail("MALFORMED_JWS", algName, kid, verifierName, startNanos, tokenBytes);
        } finally {
            verifyTimer.record(System.nanoTime() - startNanos, TimeUnit.NANOSECONDS);
        }
    }

    private static VerificationOutcome fail(
            String reason, String alg, String kid, String verifier, long startNanos, int tokenBytes) {
        long elapsedUs = (System.nanoTime() - startNanos) / 1_000;
        return new VerificationOutcome(false, reason, null, alg, kid, verifier, elapsedUs, tokenBytes);
    }
}
