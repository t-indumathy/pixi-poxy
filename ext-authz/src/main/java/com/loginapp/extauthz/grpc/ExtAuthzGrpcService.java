package com.loginapp.extauthz.grpc;

import com.google.rpc.Code;
import com.google.rpc.Status;
import com.loginapp.extauthz.model.UserClaims;
import com.loginapp.extauthz.service.AuditService;
import com.loginapp.extauthz.service.TokenService;
import io.envoyproxy.envoy.config.core.v3.HeaderValue;
import io.envoyproxy.envoy.config.core.v3.HeaderValueOption;
import io.envoyproxy.envoy.service.auth.v3.AuthorizationGrpc;
import io.envoyproxy.envoy.service.auth.v3.CheckRequest;
import io.envoyproxy.envoy.service.auth.v3.CheckResponse;
import io.envoyproxy.envoy.service.auth.v3.DeniedHttpResponse;
import io.envoyproxy.envoy.service.auth.v3.OkHttpResponse;
import io.envoyproxy.envoy.type.v3.HttpStatus;
import io.envoyproxy.envoy.type.v3.StatusCode;
import io.grpc.stub.StreamObserver;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Envoy v3 ext_authz gRPC server verifying ML-DSA-65 (and migration PS256) Bearer tokens
 * for BOTH web (forwarded by BFF after cookie->JWT swap) and mobile (forwarded by Istio Gateway).
 */
@Component
public class ExtAuthzGrpcService extends AuthorizationGrpc.AuthorizationImplBase {

    private static final Logger log = LoggerFactory.getLogger(ExtAuthzGrpcService.class);

    private final TokenService tokenService;
    private final AuditService auditService;
    private final Counter allowCounter;
    private final Counter denyCounter;
    private final Counter errorCounter;

    public ExtAuthzGrpcService(TokenService tokenService, AuditService auditService, MeterRegistry meterRegistry) {
        this.tokenService = tokenService;
        this.auditService = auditService;
        this.allowCounter = Counter.builder("ext_authz_decisions_total")
                .tag("outcome", "allow").register(meterRegistry);
        this.denyCounter = Counter.builder("ext_authz_decisions_total")
                .tag("outcome", "deny").register(meterRegistry);
        this.errorCounter = Counter.builder("ext_authz_decisions_total")
                .tag("outcome", "error").register(meterRegistry);
    }

    @Override
    public void check(CheckRequest req, StreamObserver<CheckResponse> obs) {
        String path = "-";
        try {
            var http = req.getAttributes().getRequest().getHttp();
            path = http.getPath();
            String auth = http.getHeadersOrDefault("authorization", "");
            if (!auth.startsWith("Bearer ")) {
                denyCounter.increment();
                auditService.record("DENY", "MISSING_BEARER", "-", "-", "-", "ext-authz pre-check", 0, 0, path);
                obs.onNext(deny401("Missing Bearer token", "MISSING_BEARER", 0));
                obs.onCompleted();
                return;
            }

            String token = auth.substring("Bearer ".length()).trim();
            TokenService.VerificationOutcome out = tokenService.verifyDetailed(token);

            if (out.valid()) {
                UserClaims claims = out.claims();
                allowCounter.increment();
                auditService.record("ALLOW", out.reason(), out.alg(), out.kid(), claims.userId(),
                        out.verifier(), out.verifyMicros(), out.tokenBytes(), path);
                log.info("ext_authz ALLOW sub={} sid={} alg={} kid={} us={}",
                        claims.userId(), claims.sessionId(), claims.alg(), claims.kid(), out.verifyMicros());

                OkHttpResponse.Builder ok = OkHttpResponse.newBuilder()
                        .addHeaders(header("x-user-id", claims.userId()))
                        .addHeaders(header("x-roles", claims.rolesHeader()))
                        .addHeaders(header("x-auth-alg", claims.alg()))
                        .addHeaders(header("x-auth-kid", claims.kid()))
                        .addHeaders(header("x-verified-by", "ext-authz-nimbus"))
                        .addHeaders(header("x-verify-us", String.valueOf(out.verifyMicros())))
                        .addHeaders(header("x-verifier-impl", out.verifier()))
                        .addHeadersToRemove("authorization");
                if (claims.sessionId() != null) {
                    ok.addHeaders(header("x-session-id", claims.sessionId()));
                }

                CheckResponse response = CheckResponse.newBuilder()
                        .setStatus(Status.newBuilder().setCode(Code.OK_VALUE).build())
                        .setOkResponse(ok.build())
                        .build();
                obs.onNext(response);
            } else {
                denyCounter.increment();
                auditService.record("DENY", out.reason(), out.alg(), out.kid(), "-",
                        out.verifier(), out.verifyMicros(), out.tokenBytes(), path);
                obs.onNext(deny401("Invalid or expired ML-DSA JWT", out.reason(), out.verifyMicros()));
            }
        } catch (Exception e) {
            errorCounter.increment();
            log.warn("ext_authz error: {}", e.getMessage());
            auditService.record("ERROR", "INTERNAL_ERROR", "-", "-", "-", "ext-authz", 0, 0, path);
            obs.onNext(deny401("Authorization check failed", "INTERNAL_ERROR", 0));
        }
        obs.onCompleted();
    }

    private static HeaderValueOption header(String key, String value) {
        return HeaderValueOption.newBuilder()
                .setHeader(HeaderValue.newBuilder().setKey(key).setValue(value).build())
                .build();
    }

    private static CheckResponse deny401(String message, String reason, long verifyMicros) {
        String json = "{\"error\":\"" + message + "\",\"verifiedBy\":\"ext-authz-nimbus\",\"reason\":\"" + reason + "\",\"verifyMicros\":" + verifyMicros + "}";
        return CheckResponse.newBuilder()
                .setStatus(Status.newBuilder().setCode(Code.UNAUTHENTICATED_VALUE).setMessage(message).build())
                .setDeniedResponse(DeniedHttpResponse.newBuilder()
                        .setStatus(HttpStatus.newBuilder().setCode(StatusCode.Unauthorized).build())
                        .setBody(json)
                        .addHeaders(header("content-type", "application/json"))
                        .addHeaders(header("www-authenticate", "Bearer error=\"invalid_token\""))
                        .addHeaders(header("x-verified-by", "ext-authz-nimbus"))
                        .addHeaders(header("x-verify-us", String.valueOf(verifyMicros)))
                        .build())
                .build();
    }
}
