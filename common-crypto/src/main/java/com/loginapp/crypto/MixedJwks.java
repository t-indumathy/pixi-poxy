package com.loginapp.crypto;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.jwk.RSAKey;

import java.text.ParseException;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Parses a mixed JWKS JSON containing both RFC 9964 AKP (ML-DSA-65) keys and RSA (PS256) keys.
 * Nimbus 10.x JWKSet.parse() does not yet recognize kty="AKP", so this parser cleanly separates
 * AKP keys and RSA keys by kid.
 */
public final class MixedJwks {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Map<String, AKPKey> akpKeys;
    private final Map<String, RSAKey> rsaKeys;

    public MixedJwks(Map<String, AKPKey> akpKeys, Map<String, RSAKey> rsaKeys) {
        this.akpKeys = Collections.unmodifiableMap(akpKeys);
        this.rsaKeys = Collections.unmodifiableMap(rsaKeys);
    }

    public Object findKeyById(String kid) {
        if (kid == null) return null;
        AKPKey akp = akpKeys.get(kid);
        if (akp != null) return akp;
        return rsaKeys.get(kid);
    }

    public int size() {
        return akpKeys.size() + rsaKeys.size();
    }

    @SuppressWarnings("unchecked")
    public static MixedJwks parse(String jwksJson) {
        try {
            Map<String, Object> root = MAPPER.readValue(jwksJson, new TypeReference<>() {});
            List<Map<String, Object>> keys = (List<Map<String, Object>>) root.getOrDefault("keys", List.of());

            Map<String, AKPKey> akpMap = new HashMap<>();
            Map<String, RSAKey> rsaMap = new HashMap<>();

            for (Map<String, Object> entry : keys) {
                String kty = (String) entry.get("kty");
                if (AKPKey.KTY_AKP.equals(kty)) {
                    AKPKey akp = AKPKey.fromMap(entry);
                    akpMap.put(akp.getKeyID(), akp);
                } else if ("RSA".equals(kty)) {
                    try {
                        RSAKey rsa = RSAKey.parse(entry);
                        if (rsa.getKeyID() != null) {
                            rsaMap.put(rsa.getKeyID(), rsa);
                        }
                    } catch (ParseException e) {
                        throw new IllegalArgumentException("Invalid RSA JWK in JWKS", e);
                    }
                }
            }
            return new MixedJwks(akpMap, rsaMap);
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed to parse mixed JWKS", e);
        }
    }
}
