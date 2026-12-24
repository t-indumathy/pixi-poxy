package com.loginapp.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;

import java.security.PrivateKey;
import java.security.Signature;
import java.util.Set;

/**
 * Nimbus JWSSigner for ML-DSA-65 backed by JDK 25+ native JCA provider.
 * Isolated here so upgrading to Nimbus 11.0 GA is a single-class swap.
 */
public final class MLDSASigner implements JWSSigner {

    private static final Set<JWSAlgorithm> SUPPORTED = Set.of(AKPKey.ML_DSA_65);

    private final PrivateKey privateKey;
    private final JCAContext jcaContext = new JCAContext();

    public MLDSASigner(AKPKey akpKey) {
        this.privateKey = akpKey.toPrivateKey();
    }

    @Override
    public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
        if (!AKPKey.ML_DSA_65.equals(header.getAlgorithm())) {
            throw new JOSEException("Unsupported JWS algorithm for MLDSASigner: " + header.getAlgorithm());
        }
        try {
            Signature sig = Signature.getInstance("ML-DSA");
            sig.initSign(privateKey);
            sig.update(signingInput);
            return Base64URL.encode(sig.sign());
        } catch (Exception e) {
            throw new JOSEException("ML-DSA-65 signing failed", e);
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
