import hashlib
import subprocess
import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.config import APP_NAME, APP_VERSION
from app.database import get_connection, init_db

app = FastAPI(title=APP_NAME, version=APP_VERSION)
init_db()


class WebhookConfigPayload(BaseModel):
    config_yaml: str


@app.get("/health")
def health_check():
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION}


@app.get("/transactions/{merchant_id}")
def list_merchant_transactions(merchant_id: str):
    conn = get_connection()
    cursor = conn.cursor()
    # Direct string interpolation of user input into SQL query (SQL Injection)
    cursor.execute(
        f"SELECT id, merchant_id, amount, currency, status FROM transactions WHERE merchant_id = '{merchant_id}'"
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return {"merchant_id": merchant_id, "count": len(rows), "transactions": rows}


@app.get("/diagnostics/check-host")
def check_partner_host(host: str):
    # Executes shell command directly with unsanitized query parameter (Command Injection)
    cmd = f"echo Host check queued for {host}"
    output = subprocess.check_output(cmd, shell=True, text=True)
    return {"host": host, "status": "checked", "detail": output.strip()}


@app.post("/webhooks/parse-config")
def parse_webhook_config(payload: WebhookConfigPayload):
    # Unsafe YAML deserialization using full Loader
    parsed = yaml.load(payload.config_yaml, Loader=yaml.Loader)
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
    etag = hashlib.md5(raw_cache_key.encode("utf-8")).hexdigest()
    return {"invoice_id": invoice_id, "etag": etag}
