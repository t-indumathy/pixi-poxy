#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> 1. Building Maven modules and running ML-DSA + ext-authz security unit tests"
mvn clean package

echo "==> 2. Building local Docker images (shared directly with OrbStack Kubernetes)"
docker build -f loginapp/Dockerfile -t pixi-poxy/loginapp:local .
docker build -f ext-authz/Dockerfile -t pixi-poxy/ext-authz:local .
docker build -f bff/Dockerfile -t pixi-poxy/bff:local .
docker build -f api-service/Dockerfile -t pixi-poxy/api-service:local .

echo "==> 3. Ensuring Istio meshConfig registers dedicated ext-authz-mldsa provider"
if ! kubectl get configmap istio -n istio-system -o yaml 2>/dev/null | grep -q "ext-authz.pixi-poxy.svc.cluster.local"; then
  if command -v istioctl >/dev/null 2>&1; then
    istioctl install -y -f k8s/00-istio-operator.yaml
  else
    echo "ERROR: istioctl not on PATH. Add ~/tools/istio-1.32.2/bin to PATH and re-run."
    exit 1
  fi
fi

echo "==> 4. Ensuring pixi-poxy namespace has Istio sidecar injection enabled"
kubectl get ns pixi-poxy >/dev/null 2>&1 || kubectl create namespace pixi-poxy
kubectl label namespace pixi-poxy istio-injection=enabled --overwrite

echo "==> 5. Deploying Redis and Vault first and waiting until both are Ready"
kubectl apply -f k8s/01-redis.yaml
kubectl apply -f k8s/02-vault.yaml
kubectl rollout status deployment/redis -n pixi-poxy --timeout=120s
kubectl rollout status deployment/vault -n pixi-poxy --timeout=120s
sleep 2

echo "==> 6. Deploying LoginApp (requires Vault + Redis Ready) and waiting for Ready"
kubectl apply -f k8s/03-loginapp.yaml
kubectl rollout restart deployment/loginapp -n pixi-poxy
kubectl rollout status deployment/loginapp -n pixi-poxy --timeout=120s

echo "==> 7. Deploying dedicated ext-authz, BFF, and API Service and waiting for Ready"
kubectl apply -f k8s/04b-ext-authz.yaml
kubectl apply -f k8s/04-bff.yaml
kubectl apply -f k8s/05-api-service.yaml
kubectl rollout restart deployment/ext-authz deployment/bff deployment/api-service -n pixi-poxy
kubectl rollout status deployment/ext-authz -n pixi-poxy --timeout=120s
kubectl rollout status deployment/bff -n pixi-poxy --timeout=120s
kubectl rollout status deployment/api-service -n pixi-poxy --timeout=120s

echo "==> 8. Applying Istio 1.32 Gateway, VirtualService, mTLS, and ext-authz policies"
kubectl delete authorizationpolicy mobile-mldsa-ext-authz -n istio-system --ignore-not-found >/dev/null 2>&1 || true
kubectl apply -f k8s/06-istio.yaml
echo "==> Waiting 3s for Envoy xDS config propagation..."
sleep 3

echo "==> Deployed cleanly! Pods in pixi-poxy:"
kubectl get pods -n pixi-poxy
