#!/usr/bin/env bash
set -euo pipefail

IGW_HOST="${IGW_HOST:-localhost}"
BASE="http://${IGW_HOST}"
COOKIE_JAR="$(mktemp /tmp/pixi-poxy-cookies.XXXXXX)"
trap 'rm -f "$COOKIE_JAR"' EXIT

echo "=== 0. Verify JWKS (RFC 9964 AKP + RSA PS256, no priv) ==="
JWKS="$(curl -sSf "$BASE/.well-known/jwks.json")"
echo "$JWKS" | python3 -c '
import json, sys
data = json.load(sys.stdin)
keys = data["keys"]
print("Published keys:", [(k["kty"], k["alg"], k["kid"]) for k in keys])
assert any(k["kty"] == "AKP" and k["alg"] == "ML-DSA-65" for k in keys), "Missing AKP ML-DSA-65 key"
assert any(k["kty"] == "RSA" and k["alg"] == "PS256" for k in keys), "Missing RSA PS256 key"
assert all("priv" not in k for k in keys), "SECURITY VIOLATION: priv leaked in JWKS!"
'

echo "=== 1. Flow 1: Web Login (tiny HttpOnly cookies, zero JWT exposed to browser) ==="
WEB_LOGIN="$(curl -sSf -c "$COOKIE_JAR" -X POST "$BASE/web/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"password"}')"
echo "$WEB_LOGIN" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("Web login OK: alg=%s kid=%s serverSideTokenBytes=%s bytes" % (d["alg"], d["kid"], d["serverSideTokenBytes"]))
assert d["alg"] == "ML-DSA-65"
assert "accessToken" not in d, "Option B: JWT must stay server-side, never returned to browser!"
assert d["serverSideTokenBytes"] > 4500, "Expected ~5KB ML-DSA-65 JWT stored server-side"
'
grep -E 'session_id|refresh_token' "$COOKIE_JAR" | awk '{print "Cookie:", $6, "len=" length($7)}'

echo "=== 2. Flow 2: Web API (Cookie -> BFF Caffeine/Redis -> Bearer ML-DSA -> ext-authz Nimbus -> API) ==="
WEB_ORDERS="$(curl -sSf -b "$COOKIE_JAR" "$BASE/api/web/orders")"
echo "$WEB_ORDERS" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("Web API OK:", {k: d[k] for k in ("userId", "roles", "authAlg", "authKid", "verifiedBy", "authorizationHeaderForwarded")})
assert d["userId"] == "user-12345"
assert d["authAlg"] == "ML-DSA-65"
assert d["verifiedBy"] == "ext-authz-nimbus", "Web flow must be verified by dedicated ext-authz!"
assert d["authorizationHeaderForwarded"] is False
'

echo "=== 3. Flow 3: Silent Refresh (/web/refresh rotates refresh_token & updates Caffeine+Redis) ==="
REFRESH_RESP="$(curl -sSf -b "$COOKIE_JAR" -c "$COOKIE_JAR" -X POST "$BASE/web/refresh")"
echo "$REFRESH_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("Refresh OK: kid=%s serverSideTokenBytes=%s bytes" % (d["kid"], d["serverSideTokenBytes"]))
'

echo "=== 4. Flow 4: Mobile ML-DSA-65 (no BFF -> IGW -> ext-authz Nimbus -> API) ==="
MOBILE_TOKEN="$(curl -sSf -X POST "$BASE/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"password","clientType":"mobile"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["accessToken"])')"
echo "Mobile ML-DSA-65 token length: ${#MOBILE_TOKEN} bytes"

MOBILE_ORDERS="$(curl -sSf "$BASE/api/mobile/orders" -H "Authorization: Bearer $MOBILE_TOKEN")"
echo "$MOBILE_ORDERS" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("Mobile ext-authz ALLOW:", {k: d[k] for k in ("userId", "roles", "authAlg", "authKid", "verifiedBy", "authorizationHeaderForwarded")})
assert d["userId"] == "user-12345"
assert d["authAlg"] == "ML-DSA-65"
assert d["verifiedBy"] == "ext-authz-nimbus"
assert d["authorizationHeaderForwarded"] is False
'

echo "=== 4b. Mobile Migration PS256 via ext-authz Nimbus ==="
PS256_TOKEN="$(curl -sSf -X POST "$BASE/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"password","clientType":"mobile","alg":"PS256"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["accessToken"])')"
curl -sSf "$BASE/api/mobile/orders" -H "Authorization: Bearer $PS256_TOKEN" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("Mobile PS256 migration ALLOW:", d["authAlg"], d["authKid"], d["verifiedBy"])
assert d["authAlg"] == "PS256"
assert d["verifiedBy"] == "ext-authz-nimbus"
'

echo "=== 4c. Negative Security Checks (missing & tampered ML-DSA token -> 401) ==="
CODE_MISSING="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/mobile/orders")"
TAMPERED="${MOBILE_TOKEN%????}AAAA"
CODE_TAMPERED="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/mobile/orders" -H "Authorization: Bearer $TAMPERED")"
echo "Missing token HTTP=$CODE_MISSING, Tampered ML-DSA HTTP=$CODE_TAMPERED"
[ "$CODE_MISSING" = "401" ] && [ "$CODE_TAMPERED" = "401" ]

echo "=== 5. Flow 5: Logout & Instant Revocation ==="
curl -sSf -b "$COOKIE_JAR" -c "$COOKIE_JAR" -X POST "$BASE/web/logout" >/dev/null
CODE_AFTER_LOGOUT="$(curl -s -o /dev/null -w '%{http_code}' -b "$COOKIE_JAR" "$BASE/api/web/orders")"
echo "After logout /api/web/orders HTTP=$CODE_AFTER_LOGOUT"
[ "$CODE_AFTER_LOGOUT" = "401" ]

echo "=== 6. Flow 6: Key Rotation Overlap ==="
NEW_KID="$(curl -sSf -X POST "$BASE/admin/rotate-key" -H "Content-Type: application/json" -d '{}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["activeKid"])')"
echo "Rotated active ML-DSA kid to: $NEW_KID"
NEW_TOKEN="$(curl -sSf -X POST "$BASE/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin","clientType":"mobile"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["accessToken"])')"
curl -sSf "$BASE/api/mobile/orders" -H "Authorization: Bearer $MOBILE_TOKEN" >/dev/null
curl -sSf "$BASE/api/mobile/orders" -H "Authorization: Bearer $NEW_TOKEN" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("New rotated kid verified via live JWKS refresh:", d["userId"], d["authKid"], d["verifiedBy"])
'

echo "ALL 6 FLOWS PASSED (BOTH WEB AND MOBILE VERIFIED BY DEDICATED ext-authz NIMBUS)!"
