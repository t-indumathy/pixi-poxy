# pixi-poxy

ML-DSA-65 (FIPS 204 / RFC 9964) JWT Authentication with **BFF (Web Cookie Handler)** + **Dedicated Istio `ext-authz` (Nimbus Verifier)** + **Istio 1.32**.

## Architecture (Option B)

- **Web flow**: `Browser (tiny HttpOnly cookie)` -> `Istio Ingress Gateway` -> `BFF (Caffeine in-memory -> Redis fallback -> swaps cookie for Bearer 5KB ML-DSA JWT)` -> `api-service sidecar` -> **`ext-authz` (Nimbus verifies ML-DSA-65)** -> `api-service`
- **Mobile flow**: `Mobile (Bearer 5KB ML-DSA JWT)` -> `Istio Ingress Gateway` -> `api-service sidecar` -> **`ext-authz` (Nimbus verifies ML-DSA-65)** -> `api-service` *(never touches BFF)*

## Components

- **`common-crypto`**: RFC 9964 `kty: AKP` JWK (1,952-byte `pub`, 32-byte `priv` seed), Nimbus `MLDSASigner` & `MLDSAVerifier` backed by JDK 25+ native JCA `ML-DSA-65`, and `MixedJwks` parser.
- **`loginapp`** (port `8081`): Authenticates users, stores private AKP seed in Vault (`secret/loginapp/ml-dsa/2026-12`), signs ~5 KB ML-DSA-65 (and migration PS256) JWTs, publishes `/.well-known/jwks.json`, writes Redis sessions (`session:<id>`, 8h TTL), publishes `session:invalidate:<id>` on logout, and supports key rotation (`POST /admin/rotate-key`).
- **`ext-authz`** (gRPC `9090`, health/metrics `8083`): Dedicated Envoy v3 `ext_authz` service and the **only** component doing Nimbus JWS verification for both web and mobile flows. Strips `Authorization` and injects `x-user-id`, `x-roles`, `x-auth-alg`, `x-auth-kid`, `x-verified-by: ext-authz-nimbus`.
- **`bff`** (HTTP `8080`): Web-only cookie/session handler with zero JWS verification. Uses Caffeine in-memory cache with Redis fallback on miss, never exposes the 5 KB JWT to browser JS, and swaps `session_id` cookie -> `Authorization: Bearer <ML-DSA-65>` when calling `api-service`.
- **`api-service`** (port `8082`): Trusts `x-user-id` and `x-roles` injected by `ext-authz` over Istio `STRICT` mTLS.

## Quick Start (Mac + OrbStack + Istio 1.32)

```bash
./scripts/build-and-deploy.sh
./scripts/test-e2e.sh
```

Then open `http://localhost/` in your browser (login as `alice` / `password`).
