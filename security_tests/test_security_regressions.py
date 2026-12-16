"""Tests de non-régression sécurité (module 2).

Chaque test échoue sur le code vulnérable d'origine et passe sur le code corrigé.
Ils vivent hors de tests/, qui reste la suite de contrat fournie, jamais modifiée.
"""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_sql_injection_is_not_interpreted():
    # Avant : la tautologie renvoyait toutes les transactions de la table
    response = client.get("/transactions/' OR '1'='1")
    assert response.status_code == 200
    assert response.json()["count"] == 0


def test_command_injection_is_rejected():
    # Avant : le shell exécutait `id` après le `;`
    response = client.get("/diagnostics/check-host", params={"host": "x; id"})
    assert response.status_code == 400


def test_unsafe_yaml_object_is_rejected():
    # Avant : yaml.Loader instanciait l'objet et exécutait la commande
    payload = {"config_yaml": '!!python/object/apply:os.system ["echo pwned"]'}
    response = client.post("/webhooks/parse-config", json=payload)
    assert response.status_code == 400
