import hashlib
import hmac
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

# Deliberately fake test fixture key used only by unit tests (Gitleaks allowlist candidate)
TEST_WEBHOOK_SIGNATURE_KEY = "sk_test_51PayFlowUnitTestMockKey00000000000000000000000000"


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "PayFlow" in body["service"]


def test_list_merchant_transactions():
    response = client.get("/transactions/M-1001")
    assert response.status_code == 200
    data = response.json()
    assert data["merchant_id"] == "M-1001"
    assert data["count"] == 2


def test_diagnostics_check_host():
    response = client.get("/diagnostics/check-host", params={"host": "api.payflow.internal"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "checked"
    assert "api.payflow.internal" in data["detail"]


def test_parse_webhook_config():
    yaml_body = "endpoint: https://merchant.example.com/hook\nretries: 3\n"
    response = client.post("/webhooks/parse-config", json={"config_yaml": yaml_body})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "parsed"
    assert data["config"]["retries"] == 3


def test_invoice_cache_etag_format():
    """
    Contract test: downstream CDN expects a standard 32-char hexadecimal ETag.
    """
    response = client.get("/invoices/INV-2026-01/etag")
    assert response.status_code == 200
    data = response.json()
    assert data["invoice_id"] == "INV-2026-01"
    expected_etag = hashlib.md5(b"INV-2026-01:339.4:EUR").hexdigest()
    assert len(data["etag"]) == 32
    assert data["etag"] == expected_etag


def test_mock_webhook_hmac_helper():
    sig = hmac.new(
        TEST_WEBHOOK_SIGNATURE_KEY.encode("utf-8"),
        b"event=payment.succeeded",
        hashlib.sha256,
    ).hexdigest()
    assert len(sig) == 64
