package com.loginapp.extauthz;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.loginapp.crypto.AKPKey;
import com.loginapp.crypto.MLDSASigner;
import com.loginapp.crypto.MixedJwks;
import com.loginapp.extauthz.model.UserClaims;
import com.loginapp.extauthz.service.JwksService;
import com.loginapp.extauthz.service.TokenService;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class TokenServiceTest {

    private static AKPKey akpKey;
    private static RSAKey rsaKey;
    private static MixedJwks jwks;
    private static TokenService tokenService;

    @BeforeAll
    static void setup() throws Exception {
        akpKey = AKPKey.generate("loginapp-ml-dsa-65-2026-12");
        rsaKey = new RSAKeyGenerator(2048)
                .keyID("loginapp-ps256-2026-12")
                .algorithm(JWSAlgorithm.PS256)
                .keyUse(KeyUse.SIGNATURE)
                .generate();

        String json = new ObjectMapper().writeValueAsString(Map.of(
                "keys", List.of(akpKey.toPublicMap(), rsaKey.toPublicJWK().toJSONObject())
        ));
        jwks = MixedJwks.parse(json);
        tokenService = new TokenService(new JwksService(null, 300), new SimpleMeterRegistry());
    }

    private static JWTClaimsSet validClaims(Instant now, long ttlSeconds) {
        return new JWTClaimsSet.Builder()
                .issuer("loginapp")
                .subject("user-12345")
                .audience("api")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(ttlSeconds)))
                .claim("sid", "sess-abc123")
                .claim("roles", List.of("user"))
                .build();
    }

    @Test
    void acceptsValidMlDsa65Token() throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(AKPKey.ML_DSA_65).keyID(akpKey.getKeyID()).type(JOSEObjectType.JWT).build(),
                validClaims(Instant.now(), 900));
        jwt.sign(new MLDSASigner(akpKey));

        Optional<UserClaims> claims = tokenService.verifyAndExtract(jwt.serialize(), jwks, false);
        assertTrue(claims.isPresent());
        assertEquals("user-12345", claims.get().userId());
        assertEquals("ML-DSA-65", claims.get().alg());
    }

    @Test
    void acceptsMigrationPs256Token() throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.PS256).keyID(rsaKey.getKeyID()).type(JOSEObjectType.JWT).build(),
                validClaims(Instant.now(), 900));
        jwt.sign(new RSASSASigner(rsaKey));

        Optional<UserClaims> claims = tokenService.verifyAndExtract(jwt.serialize(), jwks, false);
        assertTrue(claims.isPresent());
        assertEquals("PS256", claims.get().alg());
    }

    @Test
    void rejectsTamperedSignature() throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(AKPKey.ML_DSA_65).keyID(akpKey.getKeyID()).build(),
                validClaims(Instant.now(), 900));
        jwt.sign(new MLDSASigner(akpKey));
        String compact = jwt.serialize();
        String tampered = compact.substring(0, compact.length() - 4) + "AAAA";
        assertTrue(tokenService.verifyAndExtract(tampered, jwks, false).isEmpty());
    }

    @Test
    void rejectsWrongKid() throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(AKPKey.ML_DSA_65).keyID("unknown-kid").build(),
                validClaims(Instant.now(), 900));
        jwt.sign(new MLDSASigner(akpKey));
        assertTrue(tokenService.verifyAndExtract(jwt.serialize(), jwks, false).isEmpty());
    }

    @Test
    void rejectsDisallowedAlgorithmHs256() throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(akpKey.getKeyID()).build(),
                validClaims(Instant.now(), 900));
        jwt.sign(new MACSigner("01234567890123456789012345678901"));
        assertTrue(tokenService.verifyAndExtract(jwt.serialize(), jwks, false).isEmpty());
    }

    @Test
    void rejectsAkpVsRsaConfusion() throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.PS256).keyID(akpKey.getKeyID()).build(),
                validClaims(Instant.now(), 900));
        jwt.sign(new RSASSASigner(rsaKey));
        assertTrue(tokenService.verifyAndExtract(jwt.serialize(), jwks, false).isEmpty());
    }

    @Test
    void rejectsExpiredAndOverlongLifetime() throws Exception {
        SignedJWT expired = new SignedJWT(
                new JWSHeader.Builder(AKPKey.ML_DSA_65).keyID(akpKey.getKeyID()).build(),
                validClaims(Instant.now().minusSeconds(1200), 600));
        expired.sign(new MLDSASigner(akpKey));
        assertTrue(tokenService.verifyAndExtract(expired.serialize(), jwks, false).isEmpty());

        SignedJWT tooLong = new SignedJWT(
                new JWSHeader.Builder(AKPKey.ML_DSA_65).keyID(akpKey.getKeyID()).build(),
                validClaims(Instant.now(), 9 * 3600));
        tooLong.sign(new MLDSASigner(akpKey));
        assertTrue(tokenService.verifyAndExtract(tooLong.serialize(), jwks, false).isEmpty());
    }
}
