package com.loginapp.crypto;

import com.nimbusds.jose.JWSAlgorithm;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * RFC 9964 Algorithm Key Pair (kty = "AKP") representation for ML-DSA-65 (FIPS 204).
 *
 * Uses JDK 25+ native ML-DSA-65 JCA provider:
 * - Public key (pub): 1,952 raw bytes (base64url encoded)
 * - Private key (priv): 32-byte seed (base64url encoded, never published in JWKS)
 */
public final class AKPKey {

    public static final String KTY_AKP = "AKP";
    public static final JWSAlgorithm ML_DSA_65 = new JWSAlgorithm("ML-DSA-65");

    // Fixed DER prefixes for ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18)
    // X.509 SubjectPublicKeyInfo header (22 bytes) + 1,952-byte raw public key = 1,974 bytes
    private static final byte[] ML_DSA_65_SPKI_PREFIX =
            HexFormat.of().parseHex("308207b2300b0609608648016503040312038207a100");
    // PKCS#8 PrivateKeyInfo seed header (22 bytes) + 32-byte seed = 54 bytes
    private static final byte[] ML_DSA_65_PKCS8_SEED_PREFIX =
            HexFormat.of().parseHex("3034020100300b060960864801650304031204228020");

    public static final int RAW_PUB_LEN = 1952;
    public static final int RAW_PRIV_SEED_LEN = 32;

    private static final Base64.Encoder B64URL_ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64URL_DEC = Base64.getUrlDecoder();

    private final String kid;
    private final JWSAlgorithm alg;
    private final String use;
    private final byte[] pubRaw;
    private final byte[] privSeed; // nullable for public-only JWK

    public AKPKey(String kid, JWSAlgorithm alg, String use, byte[] pubRaw, byte[] privSeed) {
        this.kid = Objects.requireNonNull(kid, "kid");
        this.alg = Objects.requireNonNull(alg, "alg");
        this.use = use != null ? use : "sig";
        if (pubRaw == null || pubRaw.length != RAW_PUB_LEN) {
            throw new IllegalArgumentException("Expected " + RAW_PUB_LEN + "-byte ML-DSA-65 public key");
        }
        if (privSeed != null && privSeed.length != RAW_PRIV_SEED_LEN) {
            throw new IllegalArgumentException("Expected " + RAW_PRIV_SEED_LEN + "-byte ML-DSA-65 seed");
        }
        this.pubRaw = pubRaw.clone();
        this.privSeed = privSeed != null ? privSeed.clone() : null;
    }

    public static AKPKey generate(String kid) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA-65");
            KeyPair kp = kpg.generateKeyPair();
            byte[] spki = kp.getPublic().getEncoded();
            byte[] pkcs8 = kp.getPrivate().getEncoded();

            if (spki.length != ML_DSA_65_SPKI_PREFIX.length + RAW_PUB_LEN) {
                throw new IllegalStateException("Unexpected ML-DSA-65 SPKI length: " + spki.length);
            }
            if (pkcs8.length != ML_DSA_65_PKCS8_SEED_PREFIX.length + RAW_PRIV_SEED_LEN) {
                throw new IllegalStateException("Unexpected ML-DSA-65 PKCS#8 seed length: " + pkcs8.length);
            }

            byte[] pubRaw = Arrays.copyOfRange(spki, ML_DSA_65_SPKI_PREFIX.length, spki.length);
            byte[] privSeed = Arrays.copyOfRange(pkcs8, ML_DSA_65_PKCS8_SEED_PREFIX.length, pkcs8.length);
            return new AKPKey(kid, ML_DSA_65, "sig", pubRaw, privSeed);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate ML-DSA-65 AKPKey", e);
        }
    }

    public String getKeyID() {
        return kid;
    }

    public JWSAlgorithm getAlgorithm() {
        return alg;
    }

    public String getUse() {
        return use;
    }

    public boolean isPrivate() {
        return privSeed != null;
    }

    public String getPubBase64Url() {
        return B64URL_ENC.encodeToString(pubRaw);
    }

    public String getPrivBase64Url() {
        return privSeed != null ? B64URL_ENC.encodeToString(privSeed) : null;
    }

    public PublicKey toPublicKey() {
        try {
            byte[] spki = new byte[ML_DSA_65_SPKI_PREFIX.length + pubRaw.length];
            System.arraycopy(ML_DSA_65_SPKI_PREFIX, 0, spki, 0, ML_DSA_65_SPKI_PREFIX.length);
            System.arraycopy(pubRaw, 0, spki, ML_DSA_65_SPKI_PREFIX.length, pubRaw.length);
            return KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(spki));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to reconstruct ML-DSA-65 PublicKey", e);
        }
    }

    public PrivateKey toPrivateKey() {
        if (privSeed == null) {
            throw new IllegalStateException("AKPKey does not contain private seed");
        }
        try {
            byte[] pkcs8 = new byte[ML_DSA_65_PKCS8_SEED_PREFIX.length + privSeed.length];
            System.arraycopy(ML_DSA_65_PKCS8_SEED_PREFIX, 0, pkcs8, 0, ML_DSA_65_PKCS8_SEED_PREFIX.length);
            System.arraycopy(privSeed, 0, pkcs8, ML_DSA_65_PKCS8_SEED_PREFIX.length, privSeed.length);
            return KeyFactory.getInstance("ML-DSA-65").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to reconstruct ML-DSA-65 PrivateKey", e);
        }
    }

    public AKPKey toPublicJWK() {
        return new AKPKey(kid, alg, use, pubRaw, null);
    }

    public Map<String, Object> toPublicMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("kty", KTY_AKP);
        map.put("kid", kid);
        map.put("alg", alg.getName());
        map.put("use", use);
        map.put("pub", getPubBase64Url());
        return map;
    }

    public Map<String, Object> toPrivateMap() {
        Map<String, Object> map = toPublicMap();
        if (privSeed != null) {
            map.put("priv", getPrivBase64Url());
        }
        return map;
    }

    public static AKPKey fromMap(Map<String, Object> map) {
        String kty = (String) map.get("kty");
        if (!KTY_AKP.equals(kty)) {
            throw new IllegalArgumentException("Not an AKP key: " + kty);
        }
        String kid = (String) map.get("kid");
        String algStr = (String) map.get("alg");
        String use = (String) map.getOrDefault("use", "sig");
        String pubStr = (String) map.get("pub");
        String privStr = (String) map.get("priv");

        byte[] pubRaw = B64URL_DEC.decode(Objects.requireNonNull(pubStr, "pub"));
        byte[] privSeed = privStr != null ? B64URL_DEC.decode(privStr) : null;
        return new AKPKey(kid, JWSAlgorithm.parse(Objects.requireNonNull(algStr, "alg")), use, pubRaw, privSeed);
    }
}
