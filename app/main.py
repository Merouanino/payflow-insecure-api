import hashlib
import re

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.config import APP_NAME, APP_VERSION
from app.database import get_connection, init_db

app = FastAPI(title=APP_NAME, version=APP_VERSION)
init_db()


class WebhookConfigPayload(BaseModel):
    config_yaml: str


# Nom d'hôte RFC 1123 : labels alphanumériques séparés par des points, 253 caractères max
HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


@app.get("/health")
def health_check():
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION}


@app.get("/transactions/{merchant_id}")
def list_merchant_transactions(merchant_id: str):
    conn = get_connection()
    cursor = conn.cursor()
    # AVANT (vulnérable, injection SQL - CWE-89) : l'entrée était concaténée dans la requête.
    #   cursor.execute(
    #       f"SELECT id, merchant_id, amount, currency, status FROM transactions WHERE merchant_id = '{merchant_id}'"
    #   )
    #   Exploit : GET /transactions/' OR '1'='1  -> renvoie toutes les transactions de tous les marchands.
    # APRÈS : requête paramétrée, merchant_id est transmis comme valeur, jamais interprété comme du SQL.
    cursor.execute(
        "SELECT id, merchant_id, amount, currency, status FROM transactions WHERE merchant_id = ?",
        (merchant_id,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return {"merchant_id": merchant_id, "count": len(rows), "transactions": rows}


@app.get("/diagnostics/check-host")
def check_partner_host(host: str):
    # AVANT (vulnérable, injection de commande - CWE-78) : l'entrée partait dans un shell.
    #   cmd = f"echo Host check queued for {host}"
    #   output = subprocess.check_output(cmd, shell=True, text=True)
    #   return {"host": host, "status": "checked", "detail": output.strip()}
    #   Exploit : ?host=x; id  -> le shell exécute `id` sur le serveur.
    # APRÈS : plus aucun shell (l'ancien `echo` ne faisait qu'afficher ce texte) et
    # host est validé en liste blanche avant toute utilisation.
    if not HOSTNAME_PATTERN.fullmatch(host):
        raise HTTPException(status_code=400, detail="Invalid host name")
    return {"host": host, "status": "checked", "detail": f"Host check queued for {host}"}


@app.post("/webhooks/parse-config")
def parse_webhook_config(payload: WebhookConfigPayload):
    # AVANT (vulnérable, désérialisation non sûre - CWE-502) : le Loader complet instancie des objets Python.
    #   parsed = yaml.load(payload.config_yaml, Loader=yaml.Loader)
    #   Exploit : config_yaml = '!!python/object/apply:os.system ["id"]'  -> exécution de commande.
    # APRÈS : safe_load ne construit que des types simples (dict, list, str, int...), jamais d'objet Python.
    try:
        parsed = yaml.safe_load(payload.config_yaml)
    except yaml.YAMLError:
        raise HTTPException(status_code=400, detail="Invalid YAML")
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Invalid YAML mapping")
    return {"status": "parsed", "config": parsed}


@app.get("/invoices/{invoice_id}/etag")
def get_invoice_cache_etag(invoice_id: str):
    """
    Computes a public HTTP cache ETag for an invoice header.
    Note: Used strictly for HTTP caching/deduplication, NOT for passwords or cryptographic integrity.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT invoice_id, amount, currency FROM invoices WHERE invoice_id = ?",
        (invoice_id,),
    )
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Invoice not found")

    raw_cache_key = f"{row['invoice_id']}:{row['amount']}:{row['currency']}"
    # Faux positif Semgrep (voir DECISIONS.md section 2) : MD5 sert ici d'ETag de cache HTTP sur des
    # données publiques de la facture, pas de sécurité. Le CDN attend 32 caractères hexadécimaux.
    # nosemgrep: python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5
    etag = hashlib.md5(raw_cache_key.encode("utf-8")).hexdigest()
    return {"invoice_id": invoice_id, "etag": etag}
