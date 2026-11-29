import pytest
from fastapi import HTTPException

import app.main as relay


def test_development_fallback_rejects_replay(monkeypatch):
    monkeypatch.setattr(relay, "REDIS_URL", "")
    monkeypatch.setenv("ENVIRONMENT", "test")
    relay._seen_nonces.clear()

    relay._reject_replay("nonce-1", 1000, "UNG-NEXUS", "primary")
    with pytest.raises(HTTPException) as exc:
        relay._reject_replay("nonce-1", 1000, "UNG-NEXUS", "primary")

    assert exc.value.status_code == 401


def test_production_fails_closed_without_shared_store(monkeypatch):
    monkeypatch.setattr(relay, "REDIS_URL", "")
    monkeypatch.setenv("ENVIRONMENT", "production")
    relay._seen_nonces.clear()

    with pytest.raises(HTTPException) as exc:
        relay._reject_replay("nonce-prod", 1000, "UNG-NEXUS", "primary")

    assert exc.value.status_code == 503
    assert exc.value.detail == "shared_replay_store_required"


def test_redis_nonce_claim_is_atomic_and_scoped(monkeypatch):
    calls = []

    class FakeRedisClient:
        def set(self, key, value, nx, ex):
            calls.append((key, value, nx, ex))
            return True

    monkeypatch.setattr(relay, "REDIS_URL", "redis://redis-test:6379/0")
    monkeypatch.setattr(relay.redis.Redis, "from_url", lambda *a, **k: FakeRedisClient())

    relay._reject_replay("nonce-redis", 1000, "UNG-NEXUS", "primary")

    assert len(calls) == 1
    assert calls[0][0].startswith(relay.REPLAY_KEY_PREFIX)
    assert calls[0][2] is True
    assert calls[0][3] == relay.MAX_CLOCK_SKEW_SECONDS * 2


def test_redis_unavailable_fails_closed(monkeypatch):
    monkeypatch.setattr(relay, "REDIS_URL", "redis://redis-test:6379/0")

    def unavailable(*args, **kwargs):
        raise relay.redis.ConnectionError("offline")

    monkeypatch.setattr(relay.redis.Redis, "from_url", unavailable)

    with pytest.raises(HTTPException) as exc:
        relay._reject_replay("nonce-down", 1000, "UNG-NEXUS", "primary")

    assert exc.value.status_code == 503
    assert exc.value.detail == "replay_protection_unavailable"
