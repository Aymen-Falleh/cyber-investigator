from fastapi.testclient import TestClient

from cyberinv.main import app


def test_health_reports_missing_graph_without_crashing(monkeypatch):
    with TestClient(app) as client:

        async def down():
            raise OSError("refused")

        monkeypatch.setattr(app.state.driver, "verify_connectivity", down)
        body = client.get("/api/health").json()
    assert body["status"] == "degraded"
    assert body["graph"] is False


def test_health_never_returns_key_values(monkeypatch):
    from cyberinv.config import get_settings

    monkeypatch.setenv("GROQ_API_KEY", "super-secret")
    get_settings.cache_clear()
    with TestClient(app) as client:
        text = client.get("/api/health").text
    get_settings.cache_clear()
    assert "groq" in text and "super-secret" not in text
