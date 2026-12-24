#!/usr/bin/env bash
# =====================================================================
# Installation de la supervision (PFA DevSecOps)
# Prometheus + Grafana + Alertmanager, tableau de bord Juice Shop,
# collecte des métriques de Juice Shop et de Falco.
#
# Usage (depuis la racine du dépôt) :
#   GRAFANA_PASSWORD='mot-de-passe' bash monitoring/install.sh
# Le même script sert en local (Minikube) et sur AWS EKS.
# =====================================================================
set -euo pipefail
cd "$(dirname "$0")"

: "${GRAFANA_PASSWORD:?Définir GRAFANA_PASSWORD avant de lancer le script}"

helm repo add prometheus-community https://prometheus-community.github.io/helm-charts >/dev/null 2>&1 || true
helm repo update >/dev/null

helm upgrade --install monitoring prometheus-community/kube-prometheus-stack \
  --namespace monitoring --create-namespace \
  -f values-prometheus.yaml \
  --set grafana.adminPassword="$GRAFANA_PASSWORD" \
  --wait --timeout 20m

kubectl apply -f juice-shop-servicemonitor.yaml

# Falco sur la machine hôte : uniquement en local (Minikube).
if kubectl config current-context | grep -q minikube; then
  kubectl apply -f falco-servicemonitor.yaml
fi

kubectl create configmap pfa-dashboard-juice-shop -n monitoring \
  --from-file=pfa-juice-shop.json=dashboard-juice-shop.json \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl label configmap pfa-dashboard-juice-shop -n monitoring grafana_dashboard=1 --overwrite

kubectl get pods -n monitoring
