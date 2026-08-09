import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from api.middleware.auth import JWTAuthMiddleware
from api.routers.auth import _create_access_token, _create_refresh_token
from config.settings import cfg


@pytest.fixture
def auth_client(monkeypatch):
    monkeypatch.setattr(cfg, "asoc_dev_mode", False)
    monkeypatch.setattr(cfg, "api_keys", "fixture-key")
    app = FastAPI()
    app.add_middleware(JWTAuthMiddleware)

    @app.get("/health/ready")
    def readiness():
        return {"ready": True}

    @app.get("/incidents")
    def incidents(request: Request):
        return request.state.principal

    @app.post("/alerts")
    def alerts(request: Request):
        return request.state.principal

    return TestClient(app)


def test_readiness_is_public(auth_client):
    assert auth_client.get("/health/ready").json() == {"ready": True}


def test_protected_endpoint_rejects_anonymous_requests(auth_client):
    response = auth_client.get("/incidents")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_access_token_exposes_validated_role(auth_client):
    token, _ = _create_access_token("alice", "ANALYST")
    response = auth_client.get("/incidents", headers={"Authorization": f"Bearer {token}"})
    assert response.json() == {"username": "alice", "role": "ANALYST"}


def test_refresh_token_is_not_an_access_token(auth_client):
    token = _create_refresh_token("alice", "ANALYST")
    response = auth_client.get("/incidents", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_valid_api_key_identifies_ingestion_principal(auth_client):
    response = auth_client.post("/alerts", headers={"Authorization": "ApiKey fixture-key"})
    assert response.status_code == 200
    assert response.json() == {"username": "ingestion_key", "role": "ANALYST"}


def test_api_key_is_scoped_to_ingestion(auth_client):
    response = auth_client.get("/incidents", headers={"Authorization": "ApiKey fixture-key"})
    assert response.status_code == 403


def test_local_password_requires_development_mode(monkeypatch):
    from api.routers.auth import _authenticate

    monkeypatch.setattr(cfg, "asoc_admin_password_hash", None)
    monkeypatch.setattr(cfg, "asoc_dev_mode", False)
    assert _authenticate("analyst1", "admin") is None
    monkeypatch.setattr(cfg, "asoc_dev_mode", True)
    assert _authenticate("analyst1", "admin")["role"] == "ANALYST"
