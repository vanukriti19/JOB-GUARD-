from fastapi.testclient import TestClient
from app.core.security import is_safe_public_url, sanitize_untrusted_text
from app.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["phase"].startswith("phase-")
    assert "integrations" in payload
    assert "missing_credentials" in payload


def test_modules_endpoint():
    response = client.get("/api/meta/modules")
    assert response.status_code == 200
    modules = response.json()["modules"]
    assert len(modules) == 8
    by_id = {m["id"]: m for m in modules}
    assert by_id["offer_letter"]["status"] == "active"
    assert by_id["offer_letter"]["endpoint"] == "/api/analyze/offer-letter"


def test_ssrf_guard_blocks_private_targets():
    ok_local, _ = is_safe_public_url("http://127.0.0.1:8000/admin")
    ok_priv, _ = is_safe_public_url("http://169.254.169.254/latest/meta-data/")
    ok_pub, _ = is_safe_public_url("https://careers.example.com/apply")
    assert not ok_local
    assert not ok_priv
    assert ok_pub


def test_sanitize_untrusted_text_removes_control_chars():
    cleaned = sanitize_untrusted_text("  Offer\x00Letter\x07  ")
    assert cleaned == "OfferLetter"
