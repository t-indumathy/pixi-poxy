package com.loginapp.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;

import java.security.PublicKey;
import java.security.Signature;
import java.util.Set;

/**
 * Nimbus JWSVerifier for ML-DSA-65 backed by JDK 25+ native JCA provider.
 */
public final class MLDSAVerifier implements JWSVerifier {

    private static final Set<JWSAlgorithm> SUPPORTED = Set.of(AKPKey.ML_DSA_65);

    private final PublicKey publicKey;
    private final JCAContext jcaContext = new JCAContext();

    public MLDSAVerifier(AKPKey akpKey) {
        this.publicKey = akpKey.toPublicKey();
    }

    @Override
    public boolean verify(JWSHeader header, byte[] signingInput, Base64URL signature) throws JOSEException {
        if (!AKPKey.ML_DSA_65.equals(header.getAlgorithm())) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance("ML-DSA");
            verifier.initVerify(publicKey);
            verifier.update(signingInput);
            return verifier.verify(signature.decode());
        } catch (Exception e) {
            throw new JOSEException("ML-DSA-65 verification failed", e);
        }
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return SUPPORTED;
    }

    @Override
    public JCAContext getJCAContext() {
        return jcaContext;
    }
}
