from fastapi.testclient import TestClient

from cyberinv.config import get_settings
from cyberinv.main import app


def test_health_reports_missing_graph_without_crashing(monkeypatch):
    monkeypatch.setenv("NEO4J_URI", "bolt://127.0.0.1:1")
    get_settings.cache_clear()
    with TestClient(app, base_url="http://localhost") as client:
        body = client.get("/api/health").json()
    get_settings.cache_clear()
    assert body["status"] == "degraded"
    assert body["graph"] is False


def test_health_never_returns_key_values(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "super-secret")
    monkeypatch.setenv("NEO4J_URI", "bolt://127.0.0.1:1")
    get_settings.cache_clear()
    with TestClient(app, base_url="http://localhost") as client:
        text = client.get("/api/health").text
    get_settings.cache_clear()
    assert "groq" in text and "super-secret" not in text
