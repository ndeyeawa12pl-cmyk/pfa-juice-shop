# Supervision — PFA DevSecOps

Configuration de la supervision de Juice Shop, versionnée pour être réinstallable
à l'identique en local (Minikube) et sur AWS EKS.

| Fichier | Rôle |
| --- | --- |
| `values-prometheus.yaml` | Réglages légers du chart Helm `kube-prometheus-stack` (Prometheus, Grafana, Alertmanager) |
| `juice-shop-servicemonitor.yaml` | Demande à Prometheus de collecter `/metrics` de Juice Shop toutes les 30 s |
| `falco-servicemonitor.yaml` | Relie Falco (installé sur la machine hôte) à Prometheus — local uniquement |
| `dashboard-juice-shop.json` | Tableau de bord Grafana « PFA - Juice Shop : supervision et sécurité » |
| `falco/pfa-metrics.yaml` | Configuration ajoutée à Falco (`/etc/falco/config.d/`) pour exposer ses métriques |
| `install.sh` | Installe et configure l'ensemble en une commande |

## Installation

```bash
GRAFANA_PASSWORD='mot-de-passe' bash monitoring/install.sh
```

Aucun secret n'est stocké dans ce dossier : le mot de passe Grafana est fourni au moment de l'installation.

## Sur AWS EKS

Les mêmes fichiers sont utilisés. Seule différence : Falco est installé dans le cluster
avec son chart Helm (`falcosecurity/falco`) au lieu de la machine hôte, et
`falco-servicemonitor.yaml` n'est plus nécessaire.
