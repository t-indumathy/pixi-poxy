# Low Level Design: ML-DSA JWT Authentication with BFF + Istio

**Version:** 1.0
**Date:** 23 Dec 2026
**Status:** Approved for Implementation
**Stack:** LoginApp (IdP), Istio 1.32, Envoy 1.40, RFC 9964, FIPS 204

![Architecture](architecture.jpg)

## 1. Problem Statement

LoginApp currently issues PS256 JWTs. Migrate to ML-DSA-65 (FIPS 204, RFC 9964).

Blockers:
1. Envoy `jwt_authn` cannot verify ML-DSA. Supports only ES, RS, PS, HS, EdDSA. Issue `envoyproxy/envoy#49839` is OPEN. Earliest native support: Envoy 1.41 / Istio 1.33, ~Feb 2027.
2. ML-DSA-65 token is ~5,000 bytes. Signature 3,309 bytes / 4,412 chars. Browser cookie limit 4,096 bytes. Token cannot be in a cookie.
3. BFF adds a hop. Must keep added latency under 1ms for 95% of requests.

## 2. Goals and Non-Goals

**Goals:**
- Issue and verify ML-DSA-65 JWS end to end.
- Support web (browser) and mobile / API clients.
- No user-visible change: no extra login, no reload logout, no delay.
- Instant revocation on logout.
- No change to API business logic. APIs trust headers from BFF.
- PS256 and ML-DSA-65 coexist during migration.

**Non-Goals:**
- ML-DSA for TLS certificates / mTLS. TLS stays RSA/ECDSA + X25519MLKEM768 (default in Envoy 1.40 / Istio 1.32).
- SLH-DSA, ML-DSA-44 / 87. Only ML-DSA-65 in v1.
- Replacing Istio Gateway. BFF complements it.
- Building a custom Envoy filter.

## 3. Decisions Summary

| Decision | Choice | Rationale |
| --- | --- | --- |
| JWT algorithm | ML-DSA-65 | NIST Category 3, balanced size / security |
| JWK type | `kty: AKP`, RFC 9964 | Required for ML-DSA. `pub` holds raw key, `priv` is 32-byte seed |
| Java JWT library | Nimbus JOSE+JWT 11.0-SNAPSHOT | Only Java lib with AKP / ML-DSA in Dec 2026. 10.x has no support |
| Crypto provider | JDK 25 built-in, fallback BouncyCastle PQC 1.87+ | JDK verify 129us vs BC 154us. JDK 21 and below must use BC |
| Istio JWT verification | NOT used for ML-DSA | Envoy `jwt_authn` cannot verify ML-DSA. Use `ext_authz` |
| Web token storage | Access token in JS memory, refresh token in HttpOnly cookie | Solves 5KB cookie problem. Cookie holds only 32-byte opaque token |
| BFF placement | Behind Istio Gateway, in front of APIs | Gateway does TLS + routing. BFF does session + ML-DSA + claims |
| BFF session storage | Caffeine local cache + Redis | Local 0.01ms, Redis 0.5-1ms. No DB per request |
| API trust model | API trusts BFF headers over mTLS, does not re-verify ML-DSA | Saves second verify, saves latency |
| Token lifetime | Access 15 min, Refresh 8h, Session 8h | Matches existing rule: exp - iat <= 8h |

## 4. Architecture

```text
Browser (Web SPA)                  Mobile App / 3rd Party
  | session_id cookie (32B)          | Authorization: Bearer ML-DSA (5KB)
  v                                  v
Istio Ingress Gateway (Envoy 1.40, BoringSSL)
    - TLS termination
    - Rate limit, WAF, routing
    - /web/*, /api/web/* -> BFF
    - /api/mobile/* -> ext_authz check
  |
  +----> BFF Service (Java 25, Spring Boot)
  |       - HTTP: /web/login, /web/refresh, /web/logout, /api/web/*
  |       - gRPC: ext_authz Check() for mobile
  |       - Session lookup: Caffeine -> Redis
  |       - Nimbus 11 + JDK 25 ML-DSA verify
  |       |
  |       +----> Redis (same AZ)
  |       |       session:<session_id> -> Session JSON, TTL 8h
  |       |
  |       +----> LoginApp (IdP)
  |               - Issues ML-DSA JWT
  |               - Publishes JWKS: https://loginapp/.well-known/jwks.json
  |               - Stores private AKP key in Vault / HSM
  |
  +----> API Services (Java / Go)
                    - Trust x-user-id, x-roles from BFF over mTLS
                    - No JWT verification
```

| Component | Stack | Responsibility |
| --- | --- | --- |
| LoginApp | Java 25, Nimbus 11, JDK ML-DSA | Authenticate, sign ML-DSA JWT, publish JWKS, manage refresh tokens |
| BFF | Java 25, Spring Boot, Nimbus 11, Caffeine, Lettuce Redis | Session lookup, ML-DSA verify (once), forward claims, ext_authz gRPC |
| Istio Gateway | Envoy 1.40, BoringSSL | TLS, routing, rate limit, ext_authz call for mobile |
| Redis | Redis 7, same AZ as BFF | Session store, TTL, pub/sub invalidation |
| Vault / HSM | HashiCorp Vault / Cloud KMS | Store private AKP seed, key rotation |
| API | Existing services | Business logic, trust BFF headers |

## 5. Data Models

### 5.1 JWK - Public (JWKS Endpoint)

Endpoint: `GET https://loginapp/.well-known/jwks.json`
Cache-Control: `max-age=300`, BFF caches 5 min.

```json
{
  "keys": [
    {
      "kty": "AKP",
      "kid": "loginapp-ml-dsa-65-2026-12",
      "alg": "ML-DSA-65",
      "use": "sig",
      "pub": "7xJ9K2mPqRsTvWxYzAbCdEfGhIjKlMnOpQrStUvWxYz..."
    },
    {
      "kty": "RSA",
      "kid": "loginapp-ps256-2026-12",
      "alg": "PS256",
      "use": "sig",
      "n": "0vx7ago...",
      "e": "AQAB"
    }
  ]
}
```

- `pub` is base64url of 1,952 byte public key.
- Both keys coexist during migration. BFF selects by `kid`.
- `priv` never in JWKS.

### 5.2 JWK - Private (Vault Only)

```json
{
  "kty": "AKP",
  "kid": "loginapp-ml-dsa-65-2026-12",
  "alg": "ML-DSA-65",
  "use": "sig",
  "pub": "7xJ9...",
  "priv": "AbCdEf..."
}
```

- `priv` is 32-byte seed, RFC 9964 format, not expanded 4,032 byte key.
- Vault path: `secret/loginapp/ml-dsa/2026-12`
- Rotation: new `kid` every 90 days, old `kid` kept 8h.

### 5.3 JWT - Access Token (ML-DSA)

```json
Header: { "typ": "JWT", "alg": "ML-DSA-65", "kid": "loginapp-ml-dsa-65-2026-12" }
Payload: {
  "iss": "loginapp",
  "sub": "user-12345",
  "aud": "api",
  "iat": 1791234567,
  "exp": 1791235467,
  "sid": "sess-abc123",
  "roles": ["user"]
}
Signature: 3,309 bytes, base64url 4,412 chars
Total: ~5,000 bytes
```

Rules:
- `exp - iat` <= 8h for refresh flow, <= 15 min for access token.
- `iss` must equal `loginapp` exactly.
- `alg` allow-list: `ML-DSA-65` only in v1, plus `PS256` during migration.
- Never in cookie or localStorage.

### 5.4 Session Object (Redis + Local Cache)

Redis key: `session:<session_id>`, TTL 8h.

```json
{
  "sessionId": "sess-abc123",
  "userId": "user-12345",
  "roles": ["user"],
  "permissions": ["read:orders", "write:orders"],
  "accessToken": "eyJhbG...ML-DSA...",
  "accessTokenExp": 1791235467,
  "refreshTokenHash": "sha256(refresh_token)",
  "createdAt": 1791234567,
  "lastAccessedAt": 1791234700,
  "clientType": "web"
}
```

- `accessToken` server-side only, never in cookie.
- `permissions` stored at login to avoid per-request DB lookup.

### 5.5 Cookie - Browser

```text
Set-Cookie: refresh_token=<opaque 32B>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=28800
Set-Cookie: session_id=sess-abc123; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=28800
```

- Size ~120 bytes total. Well under 4KB.
- `refresh_token` opaque, not JWT. Used only on `/refresh`.

## 6. Flows

![Web Flow](web-flow.jpg)

### 6.1 Flow 1: Web Login

```text
1. Browser -> Gateway -> BFF: POST /web/login {username, password}
2. BFF -> LoginApp: POST /login {username, password}
3. LoginApp: Authenticate user
4. LoginApp: Generate session_id, refresh_token (crypto random 32B)
5. LoginApp: Create ML-DSA JWT:
      - Load private AKP from Vault (cached)
      - signer = new MLDSASigner(privateKey)
      - jwt.sign(signer)
6. LoginApp: SET session:sess-abc123 <Session JSON> EX 28800 in Redis
7. LoginApp -> BFF: {accessToken, sessionId, refreshToken}
8. BFF: Put Session in local Caffeine cache
9. BFF -> Browser: Set-Cookie refresh_token, session_id + Body {accessToken}
10. Browser JS: let accessToken = response.accessToken // memory only
```

### 6.2 Flow 2: Web API Call (Hot Path, 95% of traffic)

```text
1. Browser JS: fetch('/api/web/orders', {headers: {'Authorization': 'Bearer ' + accessToken}})
   Browser auto-sends Cookie: session_id
2. Gateway: Route /api/web/* -> BFF
3. BFF AuthFilter:
   a. Extract session_id from Cookie
   b. Lookup: localCache.get(session_id) -> HIT 0.01ms (95%)
      MISS -> Redis GET session:<id> 0.5ms -> put in localCache
      MISS both -> Call LoginApp to validate refresh_token (10ms, rare)
   c. Validate Session: exp > now, not revoked
   d. Skip ML-DSA re-verify. Trust Session cache. Session was created after verify at login.
   e. Build headers: x-user-id, x-roles, x-session-id, x-request-id
4. BFF -> API (mTLS): GET /orders with headers above, NO Authorization forwarded
5. API: Trust headers (mTLS peer is BFF), execute logic
6. API -> BFF -> Browser: JSON
```

Latency: BFF lookup 0.01ms local hit, BFF to API 1-2ms, API logic 20-100ms. Total added by BFF: 0.01-1ms.

### 6.3 Flow 3: Silent Refresh

```text
1. Browser fetch -> 401 (accessToken expired) OR BFF detects exp - now < 20% TTL
2. Browser: POST /web/refresh {credentials: include} // Cookie auto-sent
3. BFF -> LoginApp: POST /refresh {refreshToken, sessionId}
4. LoginApp: Hash refreshToken, compare DB hash, check not revoked
5. LoginApp: Generate new ML-DSA accessToken (15 min), update Redis, rotate refreshToken
6. BFF: Update local cache, return {accessToken}
7. Browser: accessToken = newToken, retry original call
```

User sees 200ms pause once per 15 min, no login screen. On reload, JS wiped but cookie survives, app calls /refresh on load.

### 6.4 Flow 4: Mobile / API Client

![Mobile Flow](mobile_flow.jpg)

```text
1. Mobile: POST /login -> LoginApp -> {accessToken: ML-DSA 5KB}
   Store in Keychain / Keystore, NOT cookie
2. Mobile: GET /api/mobile/orders, Authorization: Bearer <ML-DSA>
3. Gateway: ext_authz filter -> BFF gRPC Check()
4. BFF Check():
   a. Extract Authorization header
   b. Parse SignedJWT, get kid, alg
   c. Allow-list alg: ML-DSA-65 or PS256
   d. Fetch JWKS (cached 5 min), find JWK by kid
   e. If kty == AKP: verifier = new MLDSAVerifier(akpKey)
      If kty == RSA: verifier = new RSASSAVerifier(rsaKey)
   f. jwt.verify(verifier)
   g. Check iss, iat, exp, exp-iat <= 8h
   h. ALLOW + headers x-user-id, x-roles OR DENY 401
5. Envoy: ALLOW -> forward to API. DENY -> 401 to mobile.
```

### 6.5 Flow 5: Logout

```text
1. Browser: POST /web/logout
2. BFF -> LoginApp: POST /logout {sessionId, refreshToken}
3. LoginApp: DEL Redis session:<id>, mark refreshToken revoked, publish session:invalidate:<id>
4. BFF: On pub/sub, evict localCache
5. BFF -> Browser: Clear-Cookie refresh_token, session_id
6. Browser JS: accessToken = null
```

Revocation instant. Stolen accessToken dies in 15 min, cannot be refreshed.

### 6.6 Flow 6: Key Rotation

```text
Day 0: Generate new AKP keypair, kid = loginapp-ml-dsa-65-2027-03
  Publish new public key in JWKS alongside old key
  LoginApp signs with new key
Day 0-90: JWKS has 2 AKP keys. BFF selects by kid.
Day 90+8h: Remove old public key after all old tokens expired
```

## 7. BFF Implementation

### 7.1 Classes

```text
com.loginapp.bff
    - BffApplication.java
    - config/ RedisConfig.java, CaffeineConfig.java, IstioConfig.java
    - filter/ SessionAuthFilter.java, ExtAuthzGrpcService.java
    - service/ SessionService.java, TokenService.java, JwksService.java
    - model/ Session.java, UserClaims.java
    - client/ LoginAppClient.java
```

### 7.2 SessionService - Lookup

```java
public Session getSession(String sessionId) {
    Session s = localCache.getIfPresent(sessionId);
    if (s != null) {
        if (s.isExpired()) localCache.invalidate(sessionId);
        else return s;
    }
    String json = redis.get("session:" + sessionId);
    if (json != null) {
        Session fromRedis = parse(json);
        localCache.put(sessionId, fromRedis);
        return fromRedis;
    }
    Session rebuilt = loginAppClient.validateRefresh(sessionId);
    if (rebuilt != null) {
        redis.setex("session:" + sessionId, 28800, toJson(rebuilt));
        localCache.put(sessionId, rebuilt);
    }
    return rebuilt;
}
```

- Caffeine: 10k entries, 5 min TTL, 50MB, recordStats(), target hit > 95%.
- Lettuce pool: 20 conns, keep-alive, same AZ.
- Sticky: Istio DestinationRule consistentHash on session_id cookie.

### 7.3 TokenService - Nimbus Verify

```java
public boolean verify(String token, JWKSet jwkSet) {
    SignedJWT jwt = SignedJWT.parse(token);
    String kid = jwt.getHeader().getKeyID();
    JWSAlgorithm alg = jwt.getHeader().getAlgorithm();
    if (!JWSAlgorithm.ML_DSA_65.equals(alg) && !JWSAlgorithm.PS256.equals(alg))
        throw new JOSEException("Unexpected alg: " + alg);
    JWK jwk = jwkSet.getKeyByKeyId(kid);
    if (jwk == null) { jwkSet = jwksService.refresh(); jwk = jwkSet.getKeyByKeyId(kid); }
    if (jwk == null) return false;
    JWSVerifier verifier;
    if (jwk instanceof AKPKey akp) {
        if (!alg.equals(akp.getAlgorithm())) return false;
        verifier = new MLDSAVerifier(akp);
    } else if (jwk instanceof RSAKey rsa) {
        verifier = new RSASSAVerifier(rsa);
    } else return false;
    if (!jwt.verify(verifier)) return false;
    JWTClaimsSet claims = jwt.getJWTClaimsSet();
    if (!"loginapp".equals(claims.getIssuer())) return false;
    Date now = new Date();
    if (claims.getExpirationTime() == null || !claims.getExpirationTime().after(now)) return false;
    if (claims.getIssueTime() != null && claims.getIssueTime().after(now)) return false;
    if (claims.getIssueTime() != null && claims.getExpirationTime() != null) {
        long lifetime = (claims.getExpirationTime().getTime() - claims.getIssueTime().getTime()) / 1000;
        if (lifetime > 8 * 3600) return false;
    }
    return true;
}
```

### 7.4 ExtAuthz gRPC

Proto: `envoy.service.auth.v3.Authorization`
Timeout: 200ms, failure_mode_allow = false. 3 replicas, grpc.health.v1.

```java
public void check(CheckRequest req, StreamObserver<CheckResponse> obs) {
    String auth = req.getAttributes().getRequest().getHttp().getHeadersOrDefault("authorization", "");
    String token = auth.replace("Bearer ", "");
    try {
        boolean ok = tokenService.verify(token, jwksService.getCached());
        if (ok) {
            JWTClaimsSet claims = SignedJWT.parse(token).getJWTClaimsSet();
            // return ALLOW + x-user-id, x-roles
        } else {
            // return DENY 401
        }
    } catch (Exception e) { /* DENY 401 */ }
    obs.onCompleted();
}
```

## 8. Deployment

- BFF: Deployment, 3 replicas, HPA 3-10, CPU 500m, Mem 1Gi, same AZ as Redis + APIs.
- Redis: StatefulSet or managed, 1 primary + 1 replica, same AZ, AOF, maxmemory 2GB, eviction allkeys-lru.
- LoginApp: JDK 25, Nimbus 11.
- Istio Gateway: EnvoyFilter for ext_authz on /api/mobile/* only, not /api/web/*.

```yaml
# VirtualService
apiVersion: networking.istio.io/v1
kind: VirtualService
metadata: {name: api}
spec:
  hosts: ["api.example.com"]
  http:
    - match: [{uri: {prefix: "/api/web"}}]
    route: [{destination: {host: bff, port: {number: 8080}}}]
    - match: [{uri: {prefix: "/api/mobile"}}]
    route: [{destination: {host: api-service, port: {number: 8080}}}]
---
# DestinationRule: Sticky for BFF local cache
apiVersion: networking.istio.io/v1
kind: DestinationRule
metadata: {name: bff}
spec:
  host: bff
  trafficPolicy:
    loadBalancer:
      consistentHash:
        httpCookie: {name: session_id, ttl: 0s}
```

## 9. Security

- Private key: Never in code, never in JWKS, only Vault / HSM. `priv` is 32-byte seed.
- Refresh token: Opaque random, SHA256 hash in DB, HttpOnly cookie, rotated each refresh.
- Access token: Memory only for web, Keychain / Keystore for mobile. Never localStorage, never cookie.
- CSRF: SameSite=Lax + Origin check + X-CSRF-Token for POST. Header API not vulnerable to CSRF.
- XSS: Stolen access token dies in 15 min. Refresh token HttpOnly, XSS cannot read.
- Alg confusion: Allow-list ML-DSA-65 + PS256. Reject none, HS256. Check JWK alg equals token alg.
- Key confusion: kid must match JWK. Never select verifier by token alg alone.
- mTLS: BFF to API STRICT mTLS. API rejects x-user-id if peer is not BFF.
- Logging: Never log tokens, priv, refresh tokens. Log only kid, sub, sid.

## 10. Observability

Metrics:
- `bff_session_lookup_total{result: local_hit, redis_hit, miss}` target local_hit > 95%
- `bff_session_lookup_duration_ms` p99 < 2ms
- `bff_mldsa_verify_duration_us` p99 < 300us
- `bff_ext_authz_decisions_total{outcome: allow, deny, error}`

Alerts:
- Local hit < 85% for 10 min -> sticky / churn issue
- Redis p99 > 5ms -> AZ mismatch
- Ext_authz deny > 5% -> JWKS / kid issue

## 11. Performance Targets

| Operation | Target p99 | Measured |
| --- | --- | --- |
| BFF local cache lookup | 0.05ms | 0.01ms |
| BFF Redis lookup | 2ms | 0.5-1ms |
| ML-DSA-65 verify (JDK 25) | 0.3ms | 0.129ms |
| ML-DSA-65 sign (JDK 25) | 0.6ms | 0.349ms |
| BFF added latency (hot path) | 1ms | 0.01ms local hit |
| Token size (header) | 5.2KB | 5.0KB |
| Cookie size | 150B | 120B |

## 12. Migration Plan

**Phase 0: Prep (Week 1-2)** - JDK 25, Nimbus 11, generate ML-DSA keypair, publish JWKS alongside PS256, BFF in shadow mode (log only).
**Phase 1: Dual Issue (Week 3)** - LoginApp issues ML-DSA for new logins, accepts PS256 for old tokens (8h). BFF verifies both.
**Phase 2: Web Cutover (Week 4)** - Enable BFF for /api/web/*. Browser uses memory + refresh cookie.
**Phase 3: Mobile Cutover (Week 5)** - Enable ext_authz for /api/mobile/*. Keep PS256 fallback 30 days for old apps.
**Phase 4: PS256 Removal (Week 8)** - Remove PS256 from JWKS and allow-list.
**Phase 5: Native Envoy (Istio 1.33, ~Feb 2027)** - When envoy#49839 lands in Envoy 1.41 / Istio 1.33, test RequestAuthentication in canary, retire ext_authz for mobile, keep BFF for web.

## 13. Testing

- Unit: Valid / tampered signature, wrong kid, wrong alg, expired, exp-iat > 8h, AKP vs RSA confusion.
- Integration: BFF + Redis + LoginApp + JWKS rotation. Old kid still verifies during overlap.
- Load: 1,000 RPS, hit > 95%, p99 < 2ms, Redis CPU < 50%.
- Browser: Cookie < 200B, reload -> silent refresh, logout clears, new tab works.
- Security: XSS cannot read HttpOnly, alg none denied, PS256 with ML-DSA key denied.
- Chaos: Kill BFF replica, kill Redis primary, verify failover.

## 14. Risks

| Risk | Mitigation |
| --- | --- |
| Nimbus 11 SNAPSHOT API changes | Pin snapshot, wrap Nimbus in TokenService, only one class changes |
| Envoy #49839 never lands | ext_authz is production pattern, BFF already built |
| Redis outage | Local cache 5 min, LoginApp rebuild path, Redis replica |
| BFF SPOF | 3 replicas, HPA, health checks, Istio retries |
| 5KB header rejected by CDN / WAF | Test WAF limit (16KB default OK), set Envoy max_request_headers_kb 60 |
| Key compromise | HSM, rotation 90 days, new kid + old removal |

## 15. Open Questions

- LoginApp JDK: Confirm JDK 25 vs JDK 21 + BouncyCastle.
- Redis: Managed vs self-hosted? Managed preferred.
- Istio prod version: Confirm to plan upgrade to 1.33.
- Mobile release cycle: How long to keep PS256 fallback?

## Appendix A: Envoy Issue

- `envoyproxy/envoy#49839` - Add ML-DSA to jwt_authn. OPEN.
- Flow: Envoy PR merges to main -> Envoy release (quarterly Jan/Apr/Jul/Oct) -> Istio bumps ENVOY_SHA in istio/proxy -> Istio minor release (quarterly, ~1 month after Envoy) -> You upgrade via `istioctl install --revision` + pod restart.

## Appendix B: References

- RFC 9964 - ML-DSA for JOSE, AKP JWK type, 19 May 2026
- FIPS 204 - ML-DSA standard
- Connect2id - Nimbus 11.0-SNAPSHOT ML-DSA bench, 15 Dec 2026
- Envoy TLS docs - BoringSSL default, X25519MLKEM768 in 1.40
- Istio Supported Releases - 1.32 on Envoy 1.40, 1.31 on 1.39
