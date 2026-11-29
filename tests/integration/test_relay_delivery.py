import hashlib
import hmac
import json
import time
import urllib.error

from fastapi.testclient import TestClient

import app.main as relay


SECRET = "synthetic-test-only-secret"


class FakeResponse:
    status = 202

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return b'{"accepted":true,"status":"queued","message_id":"evt-synthetic-001"}'


def signed_request(payload, nonce="nonce-synthetic-001"):
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    timestamp = str(int(time.time()))
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = "\n".join(("POST", "/v1/relay", timestamp, nonce, body_hash))
    signature = hmac.new(SECRET.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "X-Lagrange-Service": "UNG-NEXUS",
        "X-Lagrange-Key-ID": "primary",
        "X-Lagrange-Timestamp": timestamp,
        "X-Lagrange-Nonce": nonce,
        "X-Lagrange-Signature": signature,
    }
    return body, headers


def relay_payload(destination="UNG-PULSAR"):
    return {
        "from": "UNG-NEXUS",
        "to": destination,
        "idempotency_key": "evt-synthetic-001",
        "payload": {
            "message_id": "evt-synthetic-001",
            "source_system": "UNG-DRACO",
            "target_system": "UNG-HORUS",
            "message_type": "synthetic.observation",
            "payload": {"observation_id": "obs-synthetic-001"},
            "correlation_id": "corr-synthetic-001",
            "trace_id": "trace-synthetic-001",
            "schema_version": "1.0.0",
            "priority": 50,
            "classification": "internal",
        },
    }


def configure(monkeypatch):
    monkeypatch.setattr(relay, "REDIS_URL", "")
    monkeypatch.setenv("ENVIRONMENT", "test")
    relay._seen_nonces.clear()
    monkeypatch.setattr(relay, "_resolve_secret", lambda service, key_id: SECRET)
    monkeypatch.setattr(relay, "_service_registry", lambda: {
        "UNG-PULSAR": "https://pulsar.synthetic.invalid"
    })
    monkeypatch.setenv("LAGRANGE_DESTINATION_TOKENS_JSON", '{"UNG-PULSAR":"synthetic-janus-service-token"}')


def test_signed_relay_forwards_to_allowlisted_pulsar_and_returns_ack(monkeypatch):
    configure(monkeypatch)
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["body"] = json.loads(request.data.decode())
        captured["headers"] = dict(request.header_items())
        return FakeResponse()

    monkeypatch.setattr(relay.urllib.request, "urlopen", fake_urlopen)
    body, headers = signed_request(relay_payload())

    response = TestClient(relay.app).post("/v1/relay", content=body, headers=headers)

    assert response.status_code == 200
    assert response.json()["status"] == "accepted"
    assert response.json()["destination"] == "UNG-PULSAR"
    assert captured["url"] == "https://pulsar.synthetic.invalid/v1/nexus/inbound"
    assert captured["body"]["message_id"] == "evt-synthetic-001"
    assert captured["headers"]["X-lagrange-correlation-id"] == "evt-synthetic-001"
    assert captured["headers"]["Authorization"] == "Bearer synthetic-janus-service-token"


def test_replayed_signed_request_is_rejected(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setattr(relay.urllib.request, "urlopen", lambda *a, **k: FakeResponse())
    body, headers = signed_request(relay_payload(), nonce="nonce-replay")

    client = TestClient(relay.app)
    assert client.post("/v1/relay", content=body, headers=headers).status_code == 200
    replayed = client.post("/v1/relay", content=body, headers=headers)

    assert replayed.status_code == 401
    assert replayed.json()["detail"] == "replayed request"


def test_pulsar_forwarding_fails_closed_without_janus_token(monkeypatch):
    configure(monkeypatch)
    monkeypatch.delenv("LAGRANGE_DESTINATION_TOKENS_JSON", raising=False)
    calls = []
    monkeypatch.setattr(relay.urllib.request, "urlopen", lambda *a, **k: calls.append(a))
    body, headers = signed_request(relay_payload(), nonce="nonce-no-destination-token")

    response = TestClient(relay.app).post("/v1/relay", content=body, headers=headers)

    assert response.status_code == 503
    assert response.json()["detail"] == "destination_authorization_not_configured"
    assert calls == []


def test_unregistered_destination_is_rejected_without_forwarding(monkeypatch):
    configure(monkeypatch)
    calls = []
    monkeypatch.setattr(relay.urllib.request, "urlopen", lambda *a, **k: calls.append(a))
    body, headers = signed_request(relay_payload("UNG-UNLISTED"))

    response = TestClient(relay.app).post("/v1/relay", content=body, headers=headers)

    assert response.status_code == 404
    assert calls == []


def test_downstream_outage_is_reported_as_unavailable(monkeypatch):
    configure(monkeypatch)

    def unavailable(*args, **kwargs):
        raise urllib.error.URLError("synthetic downstream outage")

    monkeypatch.setattr(relay.urllib.request, "urlopen", unavailable)
    body, headers = signed_request(relay_payload(), nonce="nonce-outage")

    response = TestClient(relay.app).post("/v1/relay", content=body, headers=headers)

    assert response.status_code == 503
    assert "delivery_failed" in response.json()["detail"]


def test_invalid_signature_never_reaches_downstream(monkeypatch):
    configure(monkeypatch)
    calls = []
    monkeypatch.setattr(relay.urllib.request, "urlopen", lambda *a, **k: calls.append(a))
    body, headers = signed_request(relay_payload(), nonce="nonce-bad-signature")
    headers["X-Lagrange-Signature"] = "0" * 64

    response = TestClient(relay.app).post("/v1/relay", content=body, headers=headers)

    assert response.status_code == 401
    assert calls == []
