from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.middleware.rate_limiter import RateLimitMiddleware


def test_rate_limiter_returns_retry_after_for_rejected_requests(monkeypatch):
    monkeypatch.setattr(RateLimitMiddleware, "_check_rate_limit", lambda _, _ip: (False, 3))
    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, max_requests=3, window_seconds=5)

    @app.get("/incidents")
    def incidents():
        return []

    response = TestClient(app).get("/incidents")
    assert response.status_code == 429
    assert response.headers["retry-after"] == "5"
    assert response.json()["current"] == 3
