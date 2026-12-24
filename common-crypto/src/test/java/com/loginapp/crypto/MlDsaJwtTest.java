package com.loginapp.crypto;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class MlDsaJwtTest {

    @Test
    void signAndVerifyMlDsa65Jwt() throws Exception {
        AKPKey key = AKPKey.generate("loginapp-ml-dsa-65-2026-12");
        assertTrue(key.isPrivate());
        assertNull(key.toPublicMap().get("priv"));
        assertNotNull(key.toPrivateMap().get("priv"));

        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer("loginapp")
                .subject("user-12345")
                .audience("api")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(900)))
                .claim("sid", "sess-abc123")
                .claim("roles", List.of("user"))
                .build();

        JWSHeader header = new JWSHeader.Builder(AKPKey.ML_DSA_65)
                .keyID(key.getKeyID())
                .type(com.nimbusds.jose.JOSEObjectType.JWT)
                .build();

        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(new MLDSASigner(key));
        String compact = jwt.serialize();

        // LLD: signature 3,309 bytes (4,412 b64url chars), total ~5,000 bytes
        assertEquals(3309, jwt.getSignature().decode().length);
        assertTrue(compact.length() > 4500 && compact.length() < 5500, "Unexpected JWT length: " + compact.length());

        // Round-trip through JWKS JSON
        String jwksJson = new ObjectMapper().writeValueAsString(Map.of("keys", List.of(key.toPublicMap())));
        MixedJwks jwks = MixedJwks.parse(jwksJson);
        AKPKey pubOnly = (AKPKey) jwks.findKeyById(key.getKeyID());
        assertNotNull(pubOnly);
        assertFalse(pubOnly.isPrivate());

        SignedJWT parsed = SignedJWT.parse(compact);
        assertTrue(parsed.verify(new MLDSAVerifier(pubOnly)));

        // Tampered payload must fail verification
        String[] parts = compact.split("\\.");
        String tampered = parts[0] + "." + parts[1].substring(0, parts[1].length() - 2) + "AA." + parts[2];
        assertFalse(SignedJWT.parse(tampered).verify(new MLDSAVerifier(pubOnly)));
    }
}
