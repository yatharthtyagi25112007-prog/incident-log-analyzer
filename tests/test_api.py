import json

import pytest
from fastapi.testclient import TestClient

import app.llm_analyzer as llm
from app.main import app

client = TestClient(app)
LOGS = "2026-12-03 10:00:00 ERROR payments-api db timeout acquiring connection from pool (active=50/50)\n" * 3


@pytest.fixture(autouse=True)
def no_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)


def test_health_and_index():
    assert client.get("/api/health").json()["status"] == "ok"
    r = client.get("/")
    assert r.status_code == 200 and "Incident Log Analyzer" in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_empty_logs_400():
    assert client.post("/api/analyze", json={"raw_logs": "   "}).status_code == 400


def test_oversize_payload_413(monkeypatch):
    monkeypatch.setattr("app.main.MAX_LOG_BYTES", 100)
    assert client.post("/api/analyze", json={"raw_logs": "x" * 500}).status_code == 413


def test_fallback_without_key():
    body = client.post("/api/analyze", json={"raw_logs": LOGS}).json()
    assert body["analysis"]["source"] == "fallback" and body["analysis"]["warning"]
    assert "pool" in body["analysis"]["root_causes"][0]["hypothesis"].lower()


def test_filter_that_matches_nothing_400():
    r = client.post("/api/analyze", json={"raw_logs": LOGS, "service_filter": "does-not-exist"})
    assert r.status_code == 400


def test_sample_endpoints_and_path_traversal():
    names = client.get("/api/samples").json()["samples"]
    assert len(names) >= 3
    assert client.get(f"/api/samples/{names[0]}").json()["logs"]
    assert client.get("/api/samples/..%2F.env").status_code == 404


def test_llm_success_path_is_normalised(monkeypatch):
    class FakeResponse:
        text = json.dumps({
            "incident_summary": "Pool exhausted.",
            "timeline": [{"timestamp": "10:00:00", "event": "timeouts", "severity": "fatal", "count": 3, "details": "x"}],
            "root_causes": [{"rank": 1, "hypothesis": "Pool exhaustion", "confidence": "HIGH", "reasoning": "r"}],
            "next_steps": [{"step": "s", "priority": "immediate", "command_or_action": "c"}],
        })
        usage_metadata = type("U", (), {"prompt_token_count": 300, "candidates_token_count": 120})()

    monkeypatch.setenv("GEMINI_API_KEY", "dummy")
    monkeypatch.setattr(llm, "_call_gemini", lambda *a, **k: FakeResponse())
    a = client.post("/api/analyze", json={"raw_logs": LOGS}).json()["analysis"]
    assert a["source"] == "llm" and a["usage"]["prompt_tokens"] == 300
    assert a["timeline"][0]["severity"] == "INFO"        # invalid value coerced
    assert a["root_causes"][0]["confidence"] == "High"
    assert a["next_steps"][0]["priority"] == "Immediate"


def test_llm_failure_falls_back_without_leaking_details(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret-key-in-message")

    monkeypatch.setenv("GEMINI_API_KEY", "dummy")
    monkeypatch.setattr(llm, "_call_gemini", boom)
    a = client.post("/api/analyze", json={"raw_logs": LOGS}).json()["analysis"]
    assert a["source"] == "fallback" and "secret-key" not in a["warning"] and "RuntimeError" in a["warning"]


def test_malformed_llm_json_falls_back(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "dummy")
    monkeypatch.setattr(llm, "_call_gemini", lambda *a, **k: type("R", (), {"text": "not json"})())
    assert client.post("/api/analyze", json={"raw_logs": LOGS}).json()["analysis"]["source"] == "fallback"
