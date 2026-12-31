import bcrypt
from pydantic import SecretStr

from api.routers.auth import _authenticate
from config.settings import cfg


def test_authenticate_verifies_configured_bcrypt_password(monkeypatch):
    password = "test-password"
    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    monkeypatch.setattr(cfg, "asoc_dev_mode", False)
    monkeypatch.setattr(cfg, "asoc_admin_password_hash", SecretStr(password_hash.decode()))

    assert _authenticate("admin", password)["username"] == "admin"
    assert _authenticate("admin", "incorrect-password") is None
