#!/bin/sh
# =====================================================================
# Tests fonctionnels (boîte noire) de Juice Shop - PFA DevSecOps
# Usage : sh functional_tests.sh <URL_DE_BASE> [FICHIER_JUNIT]
# Vérifie que les fonctions principales de l'application répondent
# correctement. Ce ne sont PAS des tests de sécurité (rôle de ZAP).
# Code de sortie : 0 si tous les tests passent, 1 sinon.
# =====================================================================
set -u

BASE_URL="${1:?URL de base attendue, ex. http://juice:3000}"
JUNIT_FILE="${2:-}"
PASS=0
FAIL=0
CASES=""

record() {
    # $1 = nom du test, $2 = OK|KO, $3 = détail
    if [ "$2" = "OK" ]; then
        PASS=$((PASS + 1))
        echo "  [OK] $1"
        CASES="$CASES<testcase classname=\"juice-shop.fonctionnel\" name=\"$1\"/>"
    else
        FAIL=$((FAIL + 1))
        echo "  [KO] $1 -> $3"
        CASES="$CASES<testcase classname=\"juice-shop.fonctionnel\" name=\"$1\"><failure message=\"$3\"/></testcase>"
    fi
}

# Envoie une requête et vérifie le code HTTP + un texte attendu dans la réponse.
# $1 nom, $2 code attendu, $3 texte attendu (vide = pas de contrôle), $4.. options curl
check() {
    name="$1"; expected_code="$2"; expected_text="$3"; shift 3
    body_file="/tmp/ft_body.$$"
    code=$(curl -s -o "$body_file" -w '%{http_code}' --max-time 20 "$@" 2>/dev/null) || code="000"
    if [ "$code" != "$expected_code" ]; then
        record "$name" KO "HTTP $code au lieu de $expected_code"
    elif [ -n "$expected_text" ] && ! grep -q "$expected_text" "$body_file"; then
        record "$name" KO "texte '$expected_text' absent de la réponse"
    else
        record "$name" OK ""
    fi
    rm -f "$body_file"
}

echo "Tests fonctionnels sur $BASE_URL"

check "Page d'accueil accessible"            200 "OWASP Juice Shop" "$BASE_URL/"
check "Version de l'application exposée"     200 '"version"'        "$BASE_URL/rest/admin/application-version"
check "Catalogue produits disponible (API)"  200 '"status":"success"' "$BASE_URL/api/Products"
check "Recherche de produit fonctionnelle"   200 "Apple Juice"      "$BASE_URL/rest/products/search?q=apple"
check "Connexion refusée si identifiants faux" 401 ""               \
      -H "Content-Type: application/json" \
      -d '{"email":"inconnu@test.local","password":"mauvais"}' \
      "$BASE_URL/rest/user/login"
check "Panier protégé sans authentification" 401 ""                 "$BASE_URL/rest/basket/1"

TOTAL=$((PASS + FAIL))
echo "Résultat : $PASS/$TOTAL tests réussis, $FAIL échec(s)."

if [ -n "$JUNIT_FILE" ]; then
    {
        echo '<?xml version="1.0" encoding="UTF-8"?>'
        echo "<testsuite name=\"Tests fonctionnels Juice Shop\" tests=\"$TOTAL\" failures=\"$FAIL\">$CASES</testsuite>"
    } > "$JUNIT_FILE"
fi

[ "$FAIL" -eq 0 ]
