package com.loginapp.idp.config;

import com.loginapp.crypto.AKPKey;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Manages the active ML-DSA-65 AKP key (backed by Vault KV v2) and migration PS256 RSA key.
 * Supports online key rotation (LLD Flow 6) while keeping previous public keys in JWKS.
 */
@Service
public class KeyVaultService {

    private static final Logger log = LoggerFactory.getLogger(KeyVaultService.class);
    private static final String INITIAL_MLDSA_KID = "loginapp-ml-dsa-65-2026-12";
    private static final String MIGRATION_RSA_KID = "loginapp-ps256-2026-12";

    private final boolean vaultEnabled;
    private final String vaultAddr;
    private final String vaultToken;
    private final String vaultKeyPath;
    private final RestClient restClient = RestClient.create();

    private final AtomicReference<AKPKey> activeAkpKey = new AtomicReference<>();
    private final CopyOnWriteArrayList<AKPKey> publishedAkpKeys = new CopyOnWriteArrayList<>();
    private volatile RSAKey migrationRsaKey;

    public KeyVaultService(
            @Value("${loginapp.vault.enabled:true}") boolean vaultEnabled,
            @Value("${loginapp.vault.addr:http://vault:8200}") String vaultAddr,
            @Value("${loginapp.vault.token:root-dev-token}") String vaultToken,
            @Value("${loginapp.vault.key-path:secret/data/loginapp/ml-dsa/2026-12}") String vaultKeyPath) {
        this.vaultEnabled = vaultEnabled;
        this.vaultAddr = vaultAddr;
        this.vaultToken = vaultToken;
        this.vaultKeyPath = vaultKeyPath;
    }

    @PostConstruct
    public void init() throws Exception {
        AKPKey loaded = loadFromVault();
        if (loaded == null) {
            loaded = AKPKey.generate(INITIAL_MLDSA_KID);
            saveToVault(loaded, vaultKeyPath);
        }
        activeAkpKey.set(loaded);
        publishedAkpKeys.add(loaded.toPublicJWK());

        this.migrationRsaKey = new RSAKeyGenerator(2048)
                .keyID(MIGRATION_RSA_KID)
                .algorithm(JWSAlgorithm.PS256)
                .keyUse(KeyUse.SIGNATURE)
                .generate();

        log.info("Initialized signing keys: active ML-DSA kid={}, migration PS256 kid={}",
                loaded.getKeyID(), migrationRsaKey.getKeyID());
    }

    public AKPKey getActiveAkpKey() {
        return activeAkpKey.get();
    }

    public RSAKey getMigrationRsaKey() {
        return migrationRsaKey;
    }

    /**
     * LLD Flow 6: Generate a new AKP keypair, publish alongside old key, switch active signer.
     */
    public synchronized AKPKey rotateMlDsaKey(String newKid) {
        String kid = (newKid != null && !newKid.isBlank())
                ? newKid
                : "loginapp-ml-dsa-65-" + Instant.now().getEpochSecond();
        AKPKey next = AKPKey.generate(kid);
        saveToVault(next, "secret/data/loginapp/ml-dsa/" + kid);
        publishedAkpKeys.add(0, next.toPublicJWK());
        activeAkpKey.set(next);
        log.info("Rotated active ML-DSA-65 signing key to kid={} (total published AKP keys={})",
                kid, publishedAkpKeys.size());
        return next;
    }

    public Map<String, Object> buildPublicJwks() {
        List<Map<String, Object>> keys = new ArrayList<>();
        for (AKPKey akp : publishedAkpKeys) {
            keys.add(akp.toPublicMap()); // priv is never included
        }
        if (migrationRsaKey != null) {
            keys.add(migrationRsaKey.toPublicJWK().toJSONObject());
        }
        Map<String, Object> jwks = new LinkedHashMap<>();
        jwks.put("keys", keys);
        return jwks;
    }

    @SuppressWarnings("unchecked")
    private AKPKey loadFromVault() {
        if (!vaultEnabled) {
            return null;
        }
        try {
            Map<String, Object> resp = restClient.get()
                    .uri(vaultAddr + "/v1/" + vaultKeyPath)
                    .header("X-Vault-Token", vaultToken)
                    .retrieve()
                    .body(Map.class);
            if (resp != null && resp.get("data") instanceof Map<?, ?> outer
                    && outer.get("data") instanceof Map<?, ?> data) {
                AKPKey key = AKPKey.fromMap((Map<String, Object>) data);
                log.info("Loaded private AKP key from Vault: kid={}", key.getKeyID());
                return key;
            }
        } catch (Exception e) {
            log.info("No existing AKP key at Vault path {} (will generate and store): {}",
                    vaultKeyPath, e.getMessage());
        }
        return null;
    }

    private void saveToVault(AKPKey key, String path) {
        if (!vaultEnabled) {
            return;
        }
        try {
            restClient.post()
                    .uri(vaultAddr + "/v1/" + path)
                    .header("X-Vault-Token", vaultToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("data", key.toPrivateMap()))
                    .retrieve()
                    .toBodilessEntity();
            log.info("Stored AKP key seed in Vault path={} kid={}", path, key.getKeyID());
        } catch (Exception e) {
            log.warn("Vault unavailable at {} ({}); continuing with in-memory AKP key kid={}",
                    vaultAddr, e.getMessage(), key.getKeyID());
        }
    }
}
