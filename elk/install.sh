#!/usr/bin/env bash
# Installation de la pile ELK (PFA DevSecOps) :
#   Elasticsearch, Logstash, Kibana + Filebeat
# Le script peut etre relance sans risque : il reprend la ou il s'est arrete.
set -euo pipefail
cd "$(dirname "$0")"

# 1. Mots de passe aleatoires, generes une seule fois, lisibles par pfa uniquement
umask 077
touch .env
add_secret() { grep -q "^$1=" .env || echo "$1=$(openssl rand -hex "$2")" >> .env; }
grep -q '^ELK_VERSION=' .env || echo "ELK_VERSION=8.15.3" >> .env
add_secret ELASTIC_PASSWORD 12
add_secret KIBANA_PASSWORD 12
add_secret KIBANA_ENCRYPTION_KEY 32
add_secret LOGSTASH_PASSWORD 12
# Dossier des journaux des pods de Minikube, vu depuis la VM
MK_VAR="$(docker volume inspect -f '{{ .Mountpoint }}' minikube)"
sed -i '/^MK_PODS_DIR=/d' .env
echo "MK_PODS_DIR=$MK_VAR/log/pods" >> .env
umask 022
set -a; . ./.env; set +a
ES="http://localhost:9200"
AUTH="elastic:$ELASTIC_PASSWORD"

# 2. Elasticsearch
echo "[1/5] Elasticsearch..."
docker compose up -d elasticsearch
ok=0
for i in $(seq 1 90); do
  if curl -s -u "$AUTH" "$ES/_cluster/health" | grep -qE '"status":"(green|yellow)"'; then ok=1; break; fi
  sleep 10
done
if [ "$ok" != 1 ]; then
  echo "ERREUR : Elasticsearch ne repond pas."; docker logs --tail 30 elasticsearch; exit 1
fi

# 3. Comptes techniques : Kibana, et Logstash avec des droits limites aux index pfa-*
echo "[2/5] Comptes kibana_system et logstash_internal..."
curl -s -f -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  "$ES/_security/user/kibana_system/_password" \
  -d "{\"password\":\"$KIBANA_PASSWORD\"}" >/dev/null
curl -s -f -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  "$ES/_security/role/logstash_writer" \
  -d '{"cluster":["monitor"],"indices":[{"names":["pfa-*"],"privileges":["create_index","create","write","index"]}]}' >/dev/null
curl -s -f -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  "$ES/_security/user/logstash_internal" \
  -d "{\"password\":\"$LOGSTASH_PASSWORD\",\"roles\":[\"logstash_writer\"]}" >/dev/null

# 4. Logstash, Filebeat et Kibana (telechargements longs la premiere fois)
echo "[3/5] Telechargement et demarrage de Logstash, Filebeat et Kibana (peut etre long)..."
docker compose up -d logstash filebeat kibana

# 5. Attendre Kibana
echo "[4/5] Attente de Kibana..."
ok=0
for i in $(seq 1 60); do
  if curl -s -u "$AUTH" http://localhost:5601/api/status | grep -q '"level":"available"'; then ok=1; break; fi
  sleep 10
done
if [ "$ok" != 1 ]; then
  echo "ERREUR : Kibana ne repond pas."; docker logs --tail 30 kibana; exit 1
fi

# 6. Vues de donnees dans Kibana
echo "[5/5] Creation des vues de donnees dans Kibana..."
for v in "pfa-k8s:Journaux Kubernetes (Juice Shop)" "pfa-falco:Alertes Falco"; do
  id="${v%%:*}"; name="${v#*:}"
  curl -s -u "$AUTH" -X POST -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
    http://localhost:5601/api/data_views/data_view \
    -d "{\"override\":true,\"data_view\":{\"id\":\"$id\",\"title\":\"$id-*\",\"name\":\"$name\",\"timeFieldName\":\"@timestamp\",\"allowNoIndex\":true}}" >/dev/null || true
done

echo
echo "TERMINE."
docker ps --format '{{.Names}}  {{.Status}}' | grep -E 'elasticsearch|logstash|filebeat|kibana'
echo "Index de journaux :"
curl -s -u "$AUTH" "$ES/_cat/indices/pfa-*?h=index,docs.count" || true
